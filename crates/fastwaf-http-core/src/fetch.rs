//! Requests the proxy itself makes: signing keys and the endpoints of an identity provider.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::{Bytes, BytesMut};
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, Request, StatusCode, Uri};
use http_body::Body as _;
use hyper::client::conn::http1;
use hyper_util::rt::TokioIo;
use rustls::ClientConfig;
use rustls::pki_types::ServerName;
use tokio::task::JoinSet;

use crate::body::{ForwardBody, Rest};
use crate::upstream::{Connector, Io};

/// A request to a server the configuration names.
#[derive(Clone, Debug)]
pub struct FetchRequest {
    /// The method.
    pub method: Method,
    /// The absolute URL.
    pub url: String,
    /// Headers besides `Host` and `Content-Length`.
    pub headers: HeaderMap,
    /// The body.
    pub body: Bytes,
}

impl FetchRequest {
    /// A `GET` of a JSON document.
    pub fn get(url: &str) -> Self {
        let json = HeaderValue::from_static("application/json");
        FetchRequest {
            method: Method::GET,
            url: url.to_owned(),
            headers: HeaderMap::from_iter([(header::ACCEPT, json)]),
            body: Bytes::new(),
        }
    }
}

/// The answer to a [`FetchRequest`].
#[derive(Clone, Debug)]
pub struct FetchResponse {
    /// The status.
    pub status: StatusCode,
    /// The whole body.
    pub body: Bytes,
}

/// Why there is no answer. The text is for logs.
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct FetchError(pub String);

/// The future of [`Fetch::fetch`].
pub type FetchFuture = Pin<Box<dyn Future<Output = Result<FetchResponse, FetchError>> + Send>>;

/// Makes the proxy's own requests. An implementation bounds the time and the size of the
/// answer and follows no redirects.
pub trait Fetch: Send + Sync + 'static {
    /// Sends `request` and reads the answer.
    fn fetch(&self, request: FetchRequest) -> FetchFuture;
}

/// One HTTP/1.1 connection per request, with TLS.
#[derive(Clone)]
pub struct HttpsFetcher {
    tls: Arc<ClientConfig>,
    connector: Arc<dyn Connector>,
    /// Time for the whole request, name resolution included.
    pub timeout: Duration,
    /// The longest answer.
    pub max_bytes: usize,
    /// Allows `http` URLs, for a server in the same cluster.
    pub allow_http: bool,
}

impl std::fmt::Debug for HttpsFetcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpsFetcher").finish_non_exhaustive()
    }
}

fn failed(what: &str) -> impl FnOnce(&dyn std::fmt::Display) -> FetchError {
    move |e| FetchError(format!("{what}: {e}"))
}

impl HttpsFetcher {
    /// A fetcher that trusts what `tls` trusts; the ALPN protocol is set here. Limits are 5
    /// seconds and 512 KiB.
    pub fn new(tls: &ClientConfig, connector: Arc<dyn Connector>) -> Self {
        let mut tls = tls.clone();
        tls.alpn_protocols = vec![b"http/1.1".to_vec()];
        HttpsFetcher {
            tls: Arc::new(tls),
            connector,
            timeout: Duration::from_secs(5),
            max_bytes: 512 * 1024,
            allow_http: false,
        }
    }

    async fn connect(&self, uri: &Uri) -> Result<Box<dyn Io>, FetchError> {
        let secure = match uri.scheme_str() {
            Some("https") => true,
            Some("http") if self.allow_http => false,
            _ => return Err(FetchError("the URL is not https".into())),
        };
        let host = uri.host().unwrap_or_default();
        let bare = host.trim_start_matches('[').trim_end_matches(']');
        let port = uri.port_u16().unwrap_or(if secure { 443 } else { 80 });
        let addresses = tokio::net::lookup_host((bare, port)).await;
        let addresses = addresses.map_err(|e| failed("name resolution")(&e))?;
        let mut last = FetchError("the host has no address".into());
        for address in addresses.take(4) {
            let io = match self.connector.connect(address).await {
                Ok(io) => io,
                Err(e) => {
                    last = failed("connection")(&e);
                    continue;
                }
            };
            if !secure {
                return Ok(io);
            }
            let name = ServerName::try_from(bare.to_owned());
            let name = name.map_err(|e| failed("server name")(&e))?;
            let tls = tokio_rustls::TlsConnector::from(Arc::clone(&self.tls));
            let io = tls.connect(name, io).await;
            return Ok(Box::new(io.map_err(|e| failed("TLS")(&e))?));
        }
        Err(last)
    }

    async fn run(self, request: FetchRequest) -> Result<FetchResponse, FetchError> {
        let uri: Uri = request.url.parse().map_err(|e| failed("URL")(&e))?;
        let authority = uri.authority().map(|a| a.as_str()).unwrap_or_default();
        if authority.is_empty() || authority.contains('@') {
            return Err(FetchError("the URL names no plain host".into()));
        }
        let io = self.connect(&uri).await?;
        let (mut send, connection) = http1::Builder::new()
            .max_buf_size(64 * 1024)
            .handshake(TokioIo::new(io))
            .await
            .map_err(|e| failed("HTTP")(&e))?;
        // Ends with this future.
        let mut tasks = JoinSet::new();
        tasks.spawn(connection);

        let length = request.body.len();
        let first = Some(request.body).filter(|b| !b.is_empty());
        let body = ForwardBody::new(first, Rest::End, Some(length as u64));
        let path = uri.path_and_query().map_or("/", |p| p.as_str());
        let mut out = Request::new(body);
        *out.uri_mut() = path.parse().map_err(|e| failed("URL")(&e))?;
        *out.headers_mut() = request.headers;
        let host = HeaderValue::from_str(authority).map_err(|e| failed("URL")(&e))?;
        out.headers_mut().insert(header::HOST, host);
        if request.method != Method::GET {
            out.headers_mut()
                .insert(header::CONTENT_LENGTH, length.into());
        }
        *out.method_mut() = request.method;
        let answer = send.send_request(out).await;
        let answer = answer.map_err(|e| failed("HTTP")(&e))?;
        let status = answer.status();
        let mut incoming = answer.into_body();
        let mut body = BytesMut::new();
        while let Some(frame) =
            std::future::poll_fn(|cx| Pin::new(&mut incoming).poll_frame(cx)).await
        {
            let frame = frame.map_err(|e| failed("HTTP")(&e))?;
            if let Some(data) = frame.data_ref() {
                if body.len() + data.len() > self.max_bytes {
                    return Err(FetchError("the answer is too long".into()));
                }
                body.extend_from_slice(data);
            }
        }
        Ok(FetchResponse {
            status,
            body: body.freeze(),
        })
    }
}

impl Fetch for HttpsFetcher {
    fn fetch(&self, request: FetchRequest) -> FetchFuture {
        let me = self.clone();
        Box::pin(async move {
            let timeout = me.timeout;
            tokio::time::timeout(timeout, me.run(request))
                .await
                .unwrap_or_else(|_| Err(FetchError("no answer in time".into())))
        })
    }
}
