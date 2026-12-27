//! Authentication by a service of the user: before a request goes to its backend, the service
//! gets a `GET` that describes it, and only a 2xx answer lets it pass.
//!
//! The contract is that of `auth_request` and forward-auth, so what works behind other proxies
//! works here. The body of the request is never sent. An answer that is no decision, or no
//! answer, refuses the request with 503.

use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use http::{Method, Request, StatusCode, Uri, Version};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};

use crate::body::{ForwardBody, Rest};
use crate::canonical::RequestHead;
use crate::headers::{is_reserved, strip_hop_by_hop};
use crate::inspect::DenyResponse;
use crate::upstream::{Answer, Backend, BackendProtocol, Upstream};

/// The most of a refusal that is passed on to the client.
const MAX_ANSWER: usize = 64 * 1024;
const QUERY: &AsciiSet = &NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// Asks a service whether a request may pass.
#[derive(Clone, Debug)]
pub struct ExternalAuth {
    /// The service.
    pub backend: Arc<Backend>,
    /// Path of the question, with a query if it has one.
    pub path: String,
    /// Request headers the service gets besides `Authorization`, `Cookie`, `Accept`,
    /// `User-Agent`, `X-Requested-With` and those that describe the request.
    pub request_headers: Vec<HeaderName>,
    /// Headers of its answer that the backend gets; the client cannot set them.
    pub response_headers: Vec<HeaderName>,
    /// Where a browser goes after a 401: a path of the same host, or a URL.
    pub sign_in: Option<String>,
    /// The parameter of [`ExternalAuth::sign_in`] with the address to come back to.
    pub return_parameter: String,
    /// For the whole answer.
    pub timeout: Duration,
}

/// What the service said about a request that may pass.
#[derive(Debug)]
pub(crate) struct Allowed {
    headers: HeaderMap,
    /// Cookies the service sets in the browser.
    pub(crate) cookies: Vec<HeaderValue>,
}

const ALWAYS: [HeaderName; 5] = [
    header::AUTHORIZATION,
    header::COOKIE,
    header::ACCEPT,
    header::USER_AGENT,
    HeaderName::from_static("x-requested-with"),
];
/// Headers of a refusal that reach the client.
const PASSED: [HeaderName; 8] = [
    header::LOCATION,
    header::WWW_AUTHENTICATE,
    header::SET_COOKIE,
    header::CONTENT_TYPE,
    header::CONTENT_LANGUAGE,
    header::CACHE_CONTROL,
    header::RETRY_AFTER,
    header::VARY,
];

impl ExternalAuth {
    pub(crate) fn compile(&self) -> Result<(), String> {
        if !self.path.starts_with('/') || self.path.parse::<Uri>().is_err() {
            return Err(format!(
                "path of the external authentication {:?}",
                self.path
            ));
        }
        let mut names = self.request_headers.iter().chain(&self.response_headers);
        if let Some(name) = names.find(|n| is_reserved(n)) {
            return Err(format!("header {name} belongs to the proxy"));
        }
        if let Some(url) = &self.sign_in {
            let own = url.starts_with('/') && !url.starts_with("//");
            let uri: Uri = url.parse().map_err(|_| "the sign-in URL is not valid")?;
            if !own && !matches!(uri.scheme_str(), Some("https" | "http")) {
                return Err("the sign-in URL is neither a path nor http(s)".into());
            }
        }
        Ok(())
    }

    fn question(&self, head: &RequestHead) -> Option<Request<ForwardBody>> {
        let mut headers = HeaderMap::new();
        for name in ALWAYS.iter().chain(&self.request_headers) {
            if !headers.contains_key(name) {
                for value in head.headers.get_all(name) {
                    headers.append(name.clone(), value.clone());
                }
            }
        }
        // Written by the proxy; other `X-Forwarded-*` are whatever the client sent.
        for name in ["x-forwarded-for", "x-forwarded-proto", "x-forwarded-host"] {
            headers.remove(name);
            for value in head.headers.get_all(name) {
                headers.append(name, value.clone());
            }
        }
        strip_hop_by_hop(&mut headers).ok()?;
        let target = head.target();
        let url = format!("{}://{}{target}", head.scheme, head.authority);
        // Last, so that none of them can come from the client.
        for (name, value) in [
            ("x-forwarded-uri", target.as_str()),
            ("x-forwarded-method", head.method.as_str()),
            ("x-original-method", head.method.as_str()),
            ("x-original-url", url.as_str()),
            ("x-auth-request-redirect", target.as_str()),
        ] {
            headers.insert(name, HeaderValue::from_str(value).ok()?);
        }
        let http2 = self.backend.protocol() == BackendProtocol::Http2;
        let uri = if http2 {
            format!(
                "{}://{}{}",
                self.backend.scheme(),
                head.authority,
                self.path
            )
        } else {
            headers.insert(header::HOST, HeaderValue::from_str(&head.authority).ok()?);
            self.path.clone()
        };
        let mut request = Request::new(ForwardBody::new(None, Rest::End, None));
        *request.method_mut() = Method::GET;
        *request.uri_mut() = uri.parse().ok()?;
        *request.version_mut() = if http2 {
            Version::HTTP_2
        } else {
            Version::HTTP_11
        };
        *request.headers_mut() = headers;
        Some(request)
    }

    /// Asks the service.
    pub(crate) async fn check(
        &self,
        upstream: &Upstream,
        head: &RequestHead,
    ) -> Result<Allowed, Box<DenyResponse>> {
        let answer = tokio::time::timeout(self.timeout, self.ask(upstream, head)).await;
        let Some(answer) = answer.ok().flatten() else {
            return Err(Box::new(unavailable()));
        };
        self.judge(answer, head)
    }

    async fn ask(&self, upstream: &Upstream, head: &RequestHead) -> Option<DenyResponse> {
        let request = self.question(head)?;
        let sent = upstream.ask(request, &self.backend).await;
        let Ok(Answer::Response(response)) = sent else {
            return None;
        };
        let (parts, mut body) = response.into_parts();
        let mut out = DenyResponse::new(parts.status);
        out.headers = parts.headers;
        if parts.status.is_success() {
            // Read a little, so that the connection can be used again.
            if !body.is_end_stream() {
                let _ = std::future::poll_fn(|cx| body.poll_next(cx)).await;
            }
            return Some(out);
        }
        let mut text = BytesMut::new();
        while let Some(frame) = std::future::poll_fn(|cx| body.poll_next(cx)).await {
            let frame = frame.ok()?;
            if let Some(data) = frame.data_ref() {
                if text.len() + data.len() > MAX_ANSWER {
                    // Half a page helps nobody; the status and the headers count.
                    text.clear();
                    out.headers.remove(header::CONTENT_TYPE);
                    break;
                }
                text.extend_from_slice(data);
            }
        }
        out.body = text.freeze();
        Some(out)
    }

    fn judge(
        &self,
        answer: DenyResponse,
        head: &RequestHead,
    ) -> Result<Allowed, Box<DenyResponse>> {
        let cookies = || answer.headers.get_all(header::SET_COOKIE).iter().cloned();
        if answer.status.is_success() {
            let mut headers = HeaderMap::new();
            for name in &self.response_headers {
                for value in answer.headers.get_all(name) {
                    headers.append(name.clone(), value.clone());
                }
            }
            return Ok(Allowed {
                headers,
                cookies: cookies().collect(),
            });
        }
        let browser = matches!(head.method, Method::GET | Method::HEAD) && !head.websocket;
        let mut out = if answer.status == StatusCode::UNAUTHORIZED
            && browser
            && let Some(location) = self.sign_in_url(head)
        {
            let mut out = DenyResponse::new(StatusCode::FOUND);
            out.headers.insert(header::LOCATION, location);
            for cookie in cookies() {
                out.headers.append(header::SET_COOKIE, cookie);
            }
            out
        } else if answer.status.is_redirection() || answer.status.is_client_error() {
            let mut out = DenyResponse::new(answer.status);
            for name in &PASSED {
                for value in answer.headers.get_all(name) {
                    out.headers.append(name.clone(), value.clone());
                }
            }
            // A coding is not among the headers that pass, and a client could not read it.
            if !answer.headers.contains_key(header::CONTENT_ENCODING) {
                out.body = answer.body;
            }
            out
        } else {
            unavailable()
        };
        out.headers
            .entry(header::CACHE_CONTROL)
            .or_insert(HeaderValue::from_static("no-store"));
        Err(Box::new(out))
    }

    fn sign_in_url(&self, head: &RequestHead) -> Option<HeaderValue> {
        let url = self.sign_in.as_deref()?;
        let back = if url.starts_with('/') {
            head.target()
        } else {
            format!("{}://{}{}", head.scheme, head.authority, head.target())
        };
        let back = utf8_percent_encode(&back, QUERY);
        let (url, fragment) = url.split_once('#').unwrap_or((url, ""));
        let mark = if url.contains('?') { '&' } else { '?' };
        let hash = if fragment.is_empty() { "" } else { "#" };
        let name = &self.return_parameter;
        HeaderValue::from_str(&format!("{url}{mark}{name}={back}{hash}{fragment}")).ok()
    }

    /// Prepares the headers of the request for the backend.
    pub(crate) fn admit(&self, allowed: &Allowed, headers: &mut HeaderMap) {
        crate::framing::remove_alike(headers, &self.response_headers);
        for name in &self.response_headers {
            for value in allowed.headers.get_all(name) {
                headers.append(name.clone(), value.clone());
            }
        }
    }
}

fn unavailable() -> DenyResponse {
    DenyResponse {
        body: Bytes::new(),
        ..DenyResponse::new(StatusCode::SERVICE_UNAVAILABLE)
    }
}
