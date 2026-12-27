//! `callerIdentity.jwt.issuers[].jwks.url`: the controller reads the key set of an identity
//! provider. One `GET` over HTTPS without redirects, and only to a public address or one in
//! `sources.remote.allowedCIDRs`, whatever the name resolves to.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use fastwaf_controller::build::MAX_REFRESH;
use fastwaf_controller::config::RemoteSourceSettings;
use fastwaf_controller::plugin::{
    FetchedDocument, PolicySource, SourceCtx, SourceError, SourceKind, SourceSpec,
};
use fastwaf_core::{BoxFut, Digest, Feature};
use fastwaf_gw_model::http::FetchIr;
use fastwaf_gw_proxy::backend_tls::{client_config, trusted_roots};
use fastwaf_http_core::{
    ConnectFuture, Connector, Fetch, FetchRequest, HttpsFetcher, TcpConnector,
};

/// The longest key set.
const MAX_BYTES: usize = 512 * 1024;

/// Reads key sets.
#[derive(Debug)]
pub struct KeySetSource {
    settings: RemoteSourceSettings,
    connector: Arc<Guarded>,
}

/// Connects to permitted addresses only.
#[derive(Debug)]
struct Guarded {
    rules: FetchIr,
    timeout: Duration,
}

impl Connector for Guarded {
    fn connect(&self, addr: SocketAddr) -> ConnectFuture {
        if !self.rules.permits(addr.ip()) {
            let text = "the address is not public and not in sources.remote.allowedCIDRs";
            return Box::pin(async move { Err(std::io::Error::other(text)) });
        }
        let (timeout, connect) = (self.timeout, TcpConnector.connect(addr));
        Box::pin(async move {
            tokio::time::timeout(timeout, connect)
                .await
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
        })
    }
}

impl KeySetSource {
    /// With `sources.remote`; an entry of `allowedCIDRs` is a range or an address.
    pub fn new(settings: &RemoteSourceSettings) -> Self {
        let allowed = settings.allowed_cidrs.iter().filter_map(|c| {
            let range = c.parse().ok();
            range.or_else(|| Some(c.parse::<std::net::IpAddr>().ok()?.into()))
        });
        let connector = Arc::new(Guarded {
            rules: FetchIr {
                allowed_cidrs: allowed.collect(),
            },
            timeout: Duration::from_secs(settings.connect_timeout_seconds.max(1)),
        });
        KeySetSource {
            settings: settings.clone(),
            connector,
        }
    }

    async fn read(&self, spec: &SourceSpec) -> Result<FetchedDocument, SourceError> {
        let invalid = |m: &str| SourceError::Invalid(m.to_owned());
        let source = spec.source.url.as_ref().ok_or_else(|| invalid("no url"))?;
        if source.secret_ref.is_some() {
            return Err(invalid(
                "secretRef needs FastWAF Enterprise; caCertificates names a private CA",
            ));
        }
        let uri: http::Uri = source.url.parse().map_err(|_| invalid("not a valid URL"))?;
        if uri.scheme_str() != Some("https") && !self.settings.allow_http {
            return Err(SourceError::NotPermitted(
                "plain http is not allowed (sources.remote.allowHttp)".into(),
            ));
        }
        let shown = format!(
            "{}://{}{}",
            uri.scheme_str().unwrap_or_default(),
            uri.host().unwrap_or_default(),
            uri.path()
        );
        let tls = trusted_roots(source.ca_certificates.as_deref())
            .and_then(|roots| client_config(roots, &[]))
            .map_err(SourceError::Invalid)?;
        let mut fetcher =
            HttpsFetcher::new(&tls, Arc::clone(&self.connector) as Arc<dyn Connector>);
        fetcher.timeout = Duration::from_secs(self.settings.timeout_seconds.max(1));
        fetcher.max_bytes = MAX_BYTES;
        fetcher.allow_http = self.settings.allow_http;
        let answer = fetcher.fetch(FetchRequest::get(&source.url)).await;
        // The author of a policy does not learn from the status what is reachable from here.
        let answer = answer.map_err(|e| {
            tracing::warn!(url = %shown, error = %e, "a key set could not be read");
            SourceError::Fetch(format!(
                "{shown}: no usable answer; the controller log says why"
            ))
        })?;
        if !answer.status.is_success() {
            let status = answer.status.as_u16();
            return Err(SourceError::Fetch(format!("{shown}: HTTP {status}")));
        }
        Ok(FetchedDocument {
            digest: Digest::sha256(&answer.body),
            bytes: answer.body,
            media_type: Some("application/json".into()),
            origin: format!("url:{shown}"),
            fetched_at: fastwaf_controller::now(),
            version: None,
            verified_by: None,
        })
    }
}

impl PolicySource for KeySetSource {
    fn kind(&self) -> SourceKind {
        SourceKind::Url
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn fetch<'a>(
        &'a self,
        spec: &'a SourceSpec,
        _ctx: &'a SourceCtx,
    ) -> BoxFut<'a, Result<FetchedDocument, SourceError>> {
        Box::pin(self.read(spec))
    }

    fn refresh_interval(&self, spec: &SourceSpec) -> Option<Duration> {
        let s = &self.settings;
        let set = spec.source.refresh_interval.as_deref();
        let set = set.and_then(fastwaf_controller::crd::parse_duration_ms);
        let interval = set.map_or(
            Duration::from_secs(s.default_refresh_seconds),
            Duration::from_millis,
        );
        let least = Duration::from_secs(s.min_refresh_seconds.max(1));
        Some(interval.max(least).min(MAX_REFRESH))
    }

    fn keeps_last_good(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fastwaf_controller::crd::{OpenApiSourceSpec, SourceSecretRef, UrlSourceSpec};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn spec(url: String) -> SourceSpec {
        SourceSpec::from_openapi(&OpenApiSourceSpec {
            name: "jwks".into(),
            url: Some(UrlSourceSpec {
                url,
                secret_ref: None,
                ca_certificates: None,
            }),
            ..Default::default()
        })
        .unwrap()
    }

    fn source(allow_http: bool, cidrs: &[&str]) -> KeySetSource {
        KeySetSource::new(&RemoteSourceSettings {
            allow_http,
            allowed_cidrs: cidrs.iter().map(|c| (*c).to_owned()).collect(),
            timeout_seconds: 5,
            ..Default::default()
        })
    }

    /// Answers every connection with `answer`; the number of connections is in the counter.
    async fn server(answer: String) -> (u16, Arc<std::sync::atomic::AtomicUsize>) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let seen = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let count = Arc::clone(&seen);
        tokio::spawn(async move {
            while let Ok((mut io, _)) = listener.accept().await {
                count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = io.read(&mut [0; 4096]).await;
                let _ = io.write_all(answer.as_bytes()).await;
            }
        });
        (port, seen)
    }

    fn ok(body: &str) -> String {
        let n = body.len();
        format!("HTTP/1.1 200 OK\r\ncontent-length: {n}\r\n\r\n{body}")
    }

    #[tokio::test]
    async fn a_key_set_is_read_from_a_permitted_address() {
        let (port, _) = server(ok("{\"keys\":[]}")).await;
        for range in ["127.0.0.0/8", "127.0.0.1"] {
            let doc = source(true, &[range])
                .read(&spec(format!("http://127.0.0.1:{port}/keys?tenant=a")))
                .await
                .unwrap();
            assert_eq!(&doc.bytes[..], b"{\"keys\":[]}");
            assert_eq!(doc.origin, "url:http://127.0.0.1/keys");
        }
    }

    #[tokio::test]
    async fn other_addresses_get_no_connection_and_the_status_does_not_say_why() {
        let (port, seen) = server(ok("{}")).await;
        let mut texts = Vec::new();
        for host in ["127.0.0.1", "localhost", "[::ffff:127.0.0.1]"] {
            let e = source(true, &["198.51.100.0/24"])
                .read(&spec(format!("http://{host}:{port}/")))
                .await
                .unwrap_err();
            texts.push(e.to_string().replace(host, "HOST"));
        }
        let closed = spec("http://127.0.0.1:1/".into());
        let e = source(true, &["127.0.0.0/8"]).read(&closed).await;
        texts.push(e.unwrap_err().to_string().replace("127.0.0.1", "HOST"));
        texts.dedup();
        assert_eq!(texts.len(), 1, "{texts:?}");
        assert_eq!(seen.load(std::sync::atomic::Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn redirects_plain_http_and_credentials_are_refused() {
        let (port, _) =
            server("HTTP/1.1 302 Found\r\nlocation: /b\r\ncontent-length: 0\r\n\r\n".into()).await;
        let url = format!("http://127.0.0.1:{port}/a");
        let e = source(true, &["127.0.0.0/8"])
            .read(&spec(url.clone()))
            .await;
        assert!(e.unwrap_err().to_string().ends_with("HTTP 302"));
        let e = source(false, &["127.0.0.0/8"]).read(&spec(url)).await;
        assert!(matches!(e, Err(SourceError::NotPermitted(_))));
        let mut with_secret = spec("https://id.example.com/keys".into());
        if let Some(u) = with_secret.source.url.as_mut() {
            u.secret_ref = Some(SourceSecretRef { name: "idp".into() });
        }
        let e = source(false, &[]).read(&with_secret).await.unwrap_err();
        assert!(e.to_string().contains("Enterprise"), "{e}");
    }

    #[test]
    fn the_interval_stays_in_its_limits() {
        let mut s = spec("https://id.example.com/keys".into());
        let at = |s: &SourceSpec| source(false, &[]).refresh_interval(s).unwrap().as_secs();
        assert_eq!(at(&s), 300);
        s.source.refresh_interval = Some("1s".into());
        assert_eq!(at(&s), 30);
        s.source.refresh_interval = Some("1h30m".into());
        assert_eq!(at(&s), 5400);
    }
}
