//! The OCI distribution API (`/v2/<name>/manifests/<ref>`, `/v2/<name>/blobs/<digest>`) with the
//! registry bearer-token flow. Manifests and blobs are checked against their sha256 digests.

use fastwaf_controller::plugin::SourceError;
use reqwest::StatusCode;
use reqwest::header::{ACCEPT, WWW_AUTHENTICATE};
use serde::Deserialize;
use sha2::Digest as _;
use url::Url;

use crate::auth::{Credentials, Scoped};
use crate::net::{NetPolicy, status_error};

const MANIFEST_TYPES: &str = "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json;q=0.9, application/vnd.oci.image.index.v1+json;q=0.5";
/// Annotation with the file name of a layer.
pub const TITLE: &str = "org.opencontainers.image.title";
const MAX_TOKEN_BYTES: u64 = 64 * 1024;
/// Largest manifest.
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// A parsed `reference`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Reference {
    /// Registry host, with its port.
    pub host: String,
    /// Repository.
    pub repository: String,
    /// Tag.
    pub tag: Option<String>,
    /// Digest (`sha256:<hex>`).
    pub digest: Option<String>,
}

/// Parses `registry/repository:tag` or `@sha256:...`; `None` when it is neither.
pub fn parse_reference(s: &str) -> Option<Reference> {
    let (rest, digest) = match s.split_once('@') {
        Some((r, d)) => (r, Some(d.to_owned())),
        None => (s, None),
    };
    let (host, path) = rest.split_once('/')?;
    let (repository, tag) = match path.rsplit_once(':') {
        Some((r, t)) if !t.contains('/') => (r.to_owned(), Some(t.to_owned())),
        _ => (path.to_owned(), None),
    };
    if host.is_empty() || repository.is_empty() || (tag.is_none() && digest.is_none()) {
        return None;
    }
    if digest.as_deref().is_some_and(|d| !valid_digest(d)) {
        return None;
    }
    Some(Reference {
        host: host.to_owned(),
        repository,
        tag,
        digest,
    })
}

fn valid_digest(d: &str) -> bool {
    d.strip_prefix("sha256:").is_some_and(|h| {
        h.len() == 64
            && h.bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    })
}

fn sha256_digest(b: &[u8]) -> String {
    format!("sha256:{}", hex::encode(sha2::Sha256::digest(b)))
}

/// A layer of a manifest.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Descriptor {
    /// Media type.
    #[serde(default)]
    pub media_type: String,
    /// Digest.
    pub digest: String,
    /// Size in bytes.
    pub size: u64,
    /// Annotations.
    #[serde(default)]
    pub annotations: std::collections::BTreeMap<String, String>,
}

/// The manifest of one artifact.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Manifest {
    #[serde(default)]
    media_type: String,
    /// Layers.
    #[serde(default)]
    pub layers: Vec<Descriptor>,
    #[serde(default)]
    manifests: Option<Vec<serde_json::Value>>,
}

/// One repository of a registry.
pub struct Registry<'a> {
    client: reqwest::Client,
    net: &'a NetPolicy,
    base: Url,
    repository: String,
    what: String,
    creds: Option<&'a Scoped>,
    token: Option<String>,
}

fn challenge(header: &str) -> Option<(String, Vec<(String, String)>)> {
    let rest = header
        .strip_prefix("Bearer ")
        .or_else(|| header.strip_prefix("bearer "))?;
    let mut realm = None;
    let mut params = Vec::new();
    let mut s = rest.trim();
    while !s.is_empty() {
        let (k, v) = s.split_once('=')?;
        let k = k.trim().trim_start_matches(',').trim();
        let v = v.trim_start();
        let (val, next) = if let Some(q) = v.strip_prefix('"') {
            let end = q.find('"')?;
            (&q[..end], &q[end + 1..])
        } else {
            match v.find(',') {
                Some(i) => (&v[..i], &v[i..]),
                None => (v, ""),
            }
        };
        if k.eq_ignore_ascii_case("realm") {
            realm = Some(val.to_owned());
        } else if k == "service" || k == "scope" {
            params.push((k.to_owned(), val.to_owned()));
        }
        s = next.trim_start().trim_start_matches(',').trim_start();
    }
    Some((realm?, params))
}

impl<'a> Registry<'a> {
    /// The repository `r` at `base` (`https://<host>/`, checked by the caller with
    /// [`NetPolicy::check_url`]); `ca` replaces the public certification authorities.
    pub fn new(
        net: &'a NetPolicy,
        base: Url,
        r: &Reference,
        creds: Option<&'a Scoped>,
        ca: Option<&[u8]>,
    ) -> Result<Self, SourceError> {
        Ok(Registry {
            client: net.client(ca)?,
            net,
            base,
            repository: r.repository.clone(),
            what: format!("oci:{}/{}", r.host, r.repository),
            creds,
            token: None,
        })
    }

    /// `oci:<host>/<repository>`, for messages.
    pub fn name(&self) -> &str {
        &self.what
    }

    fn request(&self, url: Url, accept: Option<&str>) -> reqwest::RequestBuilder {
        let mut req = self.client.get(url);
        if let Some(a) = accept {
            req = req.header(ACCEPT, a);
        }
        match (&self.token, self.creds.and_then(|c| c.for_url(&self.base))) {
            (Some(t), _) => req.bearer_auth(t),
            (None, Some(c)) => c.apply(req),
            (None, None) => req,
        }
    }

    async fn fetch_token(&mut self, header: &str) -> Result<(), SourceError> {
        let (realm, params) = challenge(header).ok_or_else(|| {
            SourceError::Fetch(format!(
                "{}: unsupported authentication challenge",
                self.what
            ))
        })?;
        let mut url = Url::parse(&realm)
            .map_err(|_| SourceError::Fetch(format!("{}: bad token realm", self.what)))?;
        self.net.check_url(&url)?;
        if url.scheme() != self.base.scheme() {
            return Err(SourceError::NotPermitted(format!(
                "{}: token realm uses another scheme",
                self.what
            )));
        }
        {
            let mut q = url.query_pairs_mut();
            for (k, v) in &params {
                q.append_pair(k, v);
            }
        }
        let mut req = self.client.get(url.clone());
        if let Some(Credentials::Basic { username, password }) =
            self.creds.and_then(|c| c.for_url(&url))
        {
            req = req.basic_auth(username, Some(password));
        }
        let what = format!("{} token", self.what);
        let resp = req
            .send()
            .await
            .map_err(|e| self.net.transport_error(&what, e))?;
        if !resp.status().is_success() {
            return Err(status_error(&what, resp.status()));
        }
        let body = self.net.read_capped(&what, resp, MAX_TOKEN_BYTES).await?;
        let v: serde_json::Value = serde_json::from_slice(&body)
            .map_err(|_| SourceError::Fetch(format!("{what}: not JSON")))?;
        let token = v["token"]
            .as_str()
            .or_else(|| v["access_token"].as_str())
            .filter(|t| !t.is_empty())
            .ok_or_else(|| SourceError::Fetch(format!("{what}: no token")))?;
        self.token = Some(token.to_owned());
        Ok(())
    }

    async fn get(
        &mut self,
        path: &str,
        accept: Option<&str>,
        max: u64,
    ) -> Result<(Vec<u8>, Option<String>), SourceError> {
        let url = self
            .base
            .join(&format!("/v2/{}/{path}", self.repository))
            .map_err(|_| SourceError::Invalid(format!("{}: bad repository", self.what)))?;
        let mut tried_token = false;
        loop {
            let resp = self
                .request(url.clone(), accept)
                .send()
                .await
                .map_err(|e| self.net.transport_error(&self.what, e))?;
            if resp.status() == StatusCode::UNAUTHORIZED && !tried_token {
                let header = resp
                    .headers()
                    .get(WWW_AUTHENTICATE)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or_default()
                    .to_owned();
                if header.to_ascii_lowercase().starts_with("bearer ") {
                    tried_token = true;
                    self.fetch_token(&header).await?;
                    continue;
                }
            }
            if !resp.status().is_success() {
                return Err(status_error(
                    &format!("{} {path}", self.what),
                    resp.status(),
                ));
            }
            let ct = resp
                .headers()
                .get(reqwest::header::CONTENT_TYPE)
                .and_then(|v| v.to_str().ok())
                .map(str::to_owned);
            let body = self.net.read_capped(&self.what, resp, max).await?;
            return Ok((body, ct));
        }
    }

    /// The manifest under a tag or digest, and its digest. An index is refused.
    pub async fn manifest(&mut self, reference: &str) -> Result<(Manifest, String), SourceError> {
        let (body, ct) = self
            .get(
                &format!("manifests/{reference}"),
                Some(MANIFEST_TYPES),
                MAX_MANIFEST_BYTES,
            )
            .await?;
        let digest = sha256_digest(&body);
        let m: Manifest = serde_json::from_slice(&body).map_err(|_| {
            SourceError::Invalid(format!("{}: manifest is not valid JSON", self.what))
        })?;
        let media = if m.media_type.is_empty() {
            ct.unwrap_or_default()
        } else {
            m.media_type.clone()
        };
        if m.manifests.is_some() || media.contains("index") || media.contains("manifest.list") {
            return Err(SourceError::Invalid(format!(
                "{}: {reference} is an index; reference a single artifact manifest",
                self.what
            )));
        }
        Ok((m, digest))
    }

    /// A layer of at most `max` bytes, checked against its digest.
    pub async fn blob(&mut self, d: &Descriptor, max: u64) -> Result<Vec<u8>, SourceError> {
        if !valid_digest(&d.digest) {
            return Err(SourceError::Invalid(format!(
                "{}: bad layer digest",
                self.what
            )));
        }
        if d.size > max {
            return Err(SourceError::Invalid(format!(
                "{}: layer larger than {max} bytes",
                self.what
            )));
        }
        let (body, _) = self.get(&format!("blobs/{}", d.digest), None, max).await?;
        if sha256_digest(&body) != d.digest {
            return Err(SourceError::Invalid(format!(
                "{}: blob {} does not match its digest",
                self.what, d.digest
            )));
        }
        Ok(body)
    }
}

/// The layers of one artifact with these titles, in order, and the manifest digest. The caller
/// verifies what it needs: nothing here checks a signature.
pub async fn files(
    net: &NetPolicy,
    reference: &str,
    creds: Option<Credentials>,
    ca: Option<&[u8]>,
    titles: &[(&str, u64)],
) -> Result<(String, Vec<Vec<u8>>), SourceError> {
    let r = parse_reference(reference).ok_or_else(|| {
        SourceError::Invalid("reference: not registry/repository:tag or @digest".into())
    })?;
    let scheme = if net.allows_http() { "http" } else { "https" };
    let base = Url::parse(&format!("{scheme}://{}/", r.host))
        .map_err(|_| SourceError::Invalid("reference: bad registry host".into()))?;
    net.check_url(&base)?;
    let creds = creds.map(|c| Scoped::only_for(c, &base));
    let mut reg = Registry::new(net, base, &r, creds.as_ref(), ca)?;
    let what = reg.name().to_owned();
    let wanted = r.digest.clone().or(r.tag.clone()).unwrap_or_default();
    let (manifest, digest) = reg.manifest(&wanted).await?;
    if r.digest.as_ref().is_some_and(|p| *p != digest) {
        return Err(SourceError::Invalid(format!(
            "{what}: manifest digest {digest} is not the pinned one"
        )));
    }
    let mut out = Vec::new();
    for (title, max) in titles {
        let layer = manifest
            .layers
            .iter()
            .find(|l| l.annotations.get(TITLE).map(String::as_str) == Some(*title))
            .ok_or_else(|| {
                SourceError::NotFound(format!("{what}@{digest}: no layer titled {title}"))
            })?;
        out.push(reg.blob(layer, *max).await?);
    }
    Ok((digest, out))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn references() {
        let d = format!("sha256:{}", "a".repeat(64));
        assert_eq!(
            parse_reference("registry.example.com/team/specs:1.4"),
            Some(Reference {
                host: "registry.example.com".into(),
                repository: "team/specs".into(),
                tag: Some("1.4".into()),
                digest: None
            })
        );
        let r = parse_reference(&format!("127.0.0.1:5000/specs@{d}")).unwrap();
        assert_eq!(
            (r.host.as_str(), r.tag, r.digest.as_deref()),
            ("127.0.0.1:5000", None, Some(d.as_str()))
        );
        assert!(parse_reference("registry.example.com/specs").is_none());
        assert!(parse_reference("specs:1").is_none());
        assert!(parse_reference("registry.example.com/specs@sha256:xyz").is_none());
    }

    #[test]
    fn challenges() {
        let (realm, params) = challenge(
            r#"Bearer realm="https://auth.example.com/token",service="registry.example.com",scope="repository:team/specs:pull""#,
        )
        .unwrap();
        assert_eq!(realm, "https://auth.example.com/token");
        assert_eq!(params.len(), 2);
        assert_eq!(params[1].1, "repository:team/specs:pull");
        assert!(challenge("Basic realm=\"x\"").is_none());
    }
}
