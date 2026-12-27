//! The optional features of HTTP rules and listeners as filters and options of the HTTP core.
//!
//! What costs something to lose lives in [`Features`] and outlives a snapshot while its
//! configuration stays the same: signing keys, the discovered endpoints of a login, and stored
//! responses. A response cache also starts empty again when a route or a WAF policy of its
//! listener changes, so nothing is served that the new configuration might refuse.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use arc_swap::ArcSwap;
use fastwaf_core::Digest;
use fastwaf_gw_model::http::{
    AuthenticationIr, BasicIr, CacheRuleIr, ClaimHeaderIr, CompressionIr, ContentCodingIr, CorsIr,
    ExternalIr, FetchIr, HttpActionIr, HttpTargetIr, JwtAlgorithmIr, JwtIr, JwtIssuerIr, JwtKeysIr,
    ListenerCacheIr, OidcIr, SameSiteIr, SessionAffinityIr, TokenSourceIr, WebSocketIr,
};
use fastwaf_gw_model::ir::ListenerIr;
use fastwaf_gw_model::{GatewaySnapshot, ListenerId};
use fastwaf_http_core::{
    Backend, BasicAuth, BasicUsers, CacheOptions, CacheRule, CacheStats, ClaimHeader, Compression,
    ConnectFuture, Connector, ContentCoding, Cors, ExternalAuth, Filter, HttpsFetcher,
    JwtAlgorithm, JwtIssuer, JwtKeys, JwtRule, JwtVerifier, ListenerCache, MemoryBudget,
    OidcConfig, OidcEndpoints, OidcLogin, RemoteKeys, ResponseCache, SameSite, SessionAffinity,
    TokenSource, WebSocketOptions,
};
use http::HeaderName;
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use serde::Serialize;

use crate::backend_tls::client_config;
use crate::conn::lock;

/// Lets the proxy's own requests go only where the snapshot permits it.
struct Guarded {
    dial: Arc<dyn Connector>,
    permitted: ArcSwap<FetchIr>,
}

impl Connector for Guarded {
    fn connect(&self, addr: SocketAddr) -> ConnectFuture {
        if self.permitted.load().permits(addr.ip()) {
            return self.dial.connect(addr);
        }
        Box::pin(async move {
            Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "the address is neither public nor allowed",
            ))
        })
    }
}

struct Stored {
    settings: ListenerCacheIr,
    /// What the listener serves; another value empties the cache.
    content: Digest,
    generation: u64,
    cache: Arc<ResponseCache>,
    /// What the metrics have counted of it.
    counted: Arc<Mutex<CacheStats>>,
}

/// What a response cache did since it was asked last.
pub(crate) struct CacheNews {
    pub(crate) listener: ListenerId,
    /// By `result` of the metric.
    pub(crate) results: [(&'static str, u64); 4],
    /// The memory in use.
    pub(crate) bytes: u64,
}

/// What the current snapshot uses, by configuration.
#[derive(Default)]
pub(crate) struct Used {
    issuers: HashSet<String>,
    logins: HashSet<String>,
    users: HashSet<Digest>,
}

/// The state of the features that outlives a snapshot.
pub(crate) struct Features {
    guard: Arc<Guarded>,
    issuers: Mutex<HashMap<String, Arc<JwtVerifier>>>,
    logins: Mutex<HashMap<String, Arc<OidcLogin>>>,
    users: Mutex<HashMap<Digest, Arc<BasicUsers>>>,
    caches: Mutex<HashMap<ListenerId, Stored>>,
}

/// The CAs of the system.
fn public_roots() -> Arc<RootCertStore> {
    static ROOTS: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    Arc::clone(ROOTS.get_or_init(|| {
        let mut roots = RootCertStore::empty();
        let found = rustls_native_certs::load_native_certs();
        let (added, _) = roots.add_parsable_certificates(found.certs);
        if added == 0 {
            tracing::warn!("no CA certificates on this system; key servers need caCertificates");
        }
        Arc::new(roots)
    }))
}

impl Features {
    pub(crate) fn new(dial: Arc<dyn Connector>) -> Self {
        Features {
            guard: Arc::new(Guarded {
                dial,
                permitted: ArcSwap::default(),
            }),
            issuers: Mutex::default(),
            logins: Mutex::default(),
            users: Mutex::default(),
            caches: Mutex::default(),
        }
    }

    fn fetcher(&self, ca_pem: Option<&str>) -> Result<Arc<HttpsFetcher>, String> {
        let roots = match ca_pem {
            None => public_roots(),
            Some(pem) => {
                let mut roots = RootCertStore::empty();
                for cert in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                    let cert = cert.map_err(|e| format!("CA certificates: {e}"))?;
                    roots
                        .add(cert)
                        .map_err(|e| format!("CA certificates: {e}"))?;
                }
                Arc::new(roots)
            }
        };
        let tls = client_config(roots, &[])?;
        let guard = Arc::clone(&self.guard) as Arc<dyn Connector>;
        Ok(Arc::new(HttpsFetcher::new(&tls, guard)))
    }

    /// The filter for the authentication of a rule.
    pub(crate) fn authentication(
        &self,
        snapshot: &GatewaySnapshot,
        ir: &AuthenticationIr,
        used: &mut Used,
    ) -> Result<Filter, String> {
        match ir {
            AuthenticationIr::Jwt(jwt) => self.jwt(jwt, used).map(Filter::Jwt),
            AuthenticationIr::Oidc(oidc) => self.login(snapshot, oidc, used).map(Filter::Oidc),
            AuthenticationIr::Basic(basic) => self.basic(snapshot, basic, used).map(Filter::Basic),
            AuthenticationIr::External(_) => Err("a service without its endpoints".into()),
        }
    }

    fn basic(
        &self,
        snapshot: &GatewaySnapshot,
        ir: &BasicIr,
        used: &mut Used,
    ) -> Result<BasicAuth, String> {
        let mut known = lock(&self.users);
        let users = match known.get(&ir.users) {
            Some(users) => Arc::clone(users),
            None => {
                let file = snapshot.basic_users.get(&ir.users);
                let users = BasicUsers::parse(&file.ok_or("the users are missing")?.file)?;
                known.insert(ir.users, Arc::clone(&users));
                users
            }
        };
        used.users.insert(ir.users);
        Ok(BasicAuth {
            users,
            realm: ir.realm.clone(),
            user_header: ir.user_header.as_deref().map(header_name).transpose()?,
            forward_credentials: ir.forward_credentials,
        })
    }

    fn jwt(&self, ir: &JwtIr, used: &mut Used) -> Result<JwtRule, String> {
        let issuers = ir
            .issuers
            .iter()
            .map(|i| {
                let key = serde_json::to_string(i).map_err(|e| e.to_string())?;
                let mut known = lock(&self.issuers);
                let verifier = match known.get(&key) {
                    Some(v) => Arc::clone(v),
                    None => {
                        let v = self.issuer(i)?;
                        known.insert(key.clone(), Arc::clone(&v));
                        v
                    }
                };
                used.issuers.insert(key);
                Ok(verifier)
            })
            .collect::<Result<_, String>>()?;
        Ok(JwtRule {
            issuers,
            sources: ir
                .sources
                .iter()
                .map(|s| {
                    Ok(match s {
                        TokenSourceIr::Bearer => TokenSource::Bearer,
                        TokenSourceIr::Header { name } => TokenSource::Header(header_name(name)?),
                        TokenSourceIr::Cookie { name } => TokenSource::Cookie(name.clone()),
                    })
                })
                .collect::<Result<_, String>>()?,
            optional: ir.optional,
            claim_headers: claim_headers(&ir.claim_headers)?,
            forward_token: ir.forward_token,
        })
    }

    fn issuer(&self, i: &JwtIssuerIr) -> Result<Arc<JwtVerifier>, String> {
        let keys = match &i.keys {
            JwtKeysIr::Inline { jwks } => JwtKeys::Inline(jwks.clone()),
            JwtKeysIr::Remote { url, ca_pem } => {
                let fetch = self.fetcher(ca_pem.as_deref())?;
                JwtKeys::Remote(RemoteKeys::new(url, fetch))
            }
        };
        JwtVerifier::new(JwtIssuer {
            issuer: i.issuer.clone(),
            audiences: i.audiences.clone(),
            algorithms: algorithms(&i.algorithms),
            keys,
            clock_skew: Duration::from_secs(u64::from(i.clock_skew_seconds)),
        })
    }

    fn login(
        &self,
        snapshot: &GatewaySnapshot,
        ir: &OidcIr,
        used: &mut Used,
    ) -> Result<Arc<OidcLogin>, String> {
        let key = serde_json::to_string(ir).map_err(|e| e.to_string())?;
        let mut known = lock(&self.logins);
        if let Some(login) = known.get(&key) {
            used.logins.insert(key);
            return Ok(Arc::clone(login));
        }
        let secrets = snapshot
            .oidc_credentials
            .get(&ir.credentials)
            .ok_or("the login's credentials are missing")?;
        let config = OidcConfig {
            endpoints: ir.endpoints.as_ref().map(|e| OidcEndpoints {
                authorization: e.authorization.clone(),
                token: e.token.clone(),
                jwks: e.jwks.clone(),
                end_session: e.end_session.clone(),
            }),
            scopes: ir.scopes.clone(),
            algorithms: algorithms(&ir.algorithms),
            cookie_name: ir.cookie_name.clone(),
            callback_path: ir.callback_path.clone(),
            logout_path: ir.logout_path.clone(),
            after_logout: ir.after_logout.clone(),
            session_lifetime: Duration::from_secs(u64::from(ir.session_seconds)),
            claim_headers: claim_headers(&ir.claim_headers)?,
            forward_access_token: ir.forward_access_token,
            ..OidcConfig::new(
                &ir.issuer,
                &ir.client_id,
                secrets.client_secret.as_str(),
                secrets.cookie_keys.iter().map(|k| k.to_vec()).collect(),
                self.fetcher(ir.ca_pem.as_deref())?,
            )
        };
        let login = OidcLogin::new(config)?;
        known.insert(key.clone(), Arc::clone(&login));
        used.logins.insert(key);
        Ok(login)
    }

    /// The caches of the listeners of a snapshot that is about to be served. Nothing changes in
    /// the current ones before [`NextCaches::commit`].
    pub(crate) fn caches(
        &self,
        snapshot: &GatewaySnapshot,
        budget: &dyn MemoryBudget,
    ) -> NextCaches {
        let current = lock(&self.caches);
        let mut next = NextCaches::default();
        for l in &snapshot.listeners {
            let l = &l.ir;
            let Some(settings) = l.http.as_ref().and_then(|h| h.cache.as_ref()) else {
                continue;
            };
            let content = content(snapshot, l);
            let (generation, cache, counted) = match current.get(&l.id) {
                Some(s) if s.settings == *settings => {
                    let generation = s.generation + u64::from(s.content != content);
                    (generation, Arc::clone(&s.cache), Arc::clone(&s.counted))
                }
                _ => {
                    let options = CacheOptions {
                        max_bytes: settings.max_bytes,
                        max_entry_bytes: usize::try_from(settings.max_entry_bytes)
                            .unwrap_or(usize::MAX),
                        max_ttl: Duration::from_secs(u64::from(settings.max_ttl_seconds)),
                    };
                    let Some(cache) = ResponseCache::new(options, budget) else {
                        tracing::warn!(
                            listener = %l.name,
                            max_bytes = settings.max_bytes,
                            "no memory for the response cache; the listener runs without one"
                        );
                        continue;
                    };
                    (0, cache, Arc::default())
                }
            };
            let stored = Stored {
                settings: settings.clone(),
                content,
                generation,
                cache,
                counted,
            };
            next.0.insert(l.id, stored);
        }
        next
    }

    /// Makes `used` and `caches` the current state.
    pub(crate) fn commit(&self, snapshot: &GatewaySnapshot, used: &Used, caches: NextCaches) {
        let permitted = snapshot.settings.fetch.clone().unwrap_or_default();
        self.guard.permitted.store(Arc::new(permitted));
        lock(&self.issuers).retain(|key, _| used.issuers.contains(key));
        lock(&self.logins).retain(|key, _| used.logins.contains(key));
        lock(&self.users).retain(|key, _| used.users.contains(key));
        let mut current = lock(&self.caches);
        for (id, next) in &caches.0 {
            // Nothing finds the responses of an earlier generation; this frees their memory.
            if let Some(old) = current.get(id)
                && Arc::ptr_eq(&old.cache, &next.cache)
                && old.generation != next.generation
            {
                old.cache.clear();
            }
        }
        *current = caches.0;
    }

    /// Forgets everything; there is no HTTP listener.
    pub(crate) fn clear(&self) {
        lock(&self.issuers).clear();
        lock(&self.logins).clear();
        lock(&self.users).clear();
        lock(&self.caches).clear();
    }

    /// What every response cache did since the last call, and the memory it uses.
    pub(crate) fn cache_news(&self) -> Vec<CacheNews> {
        let caches = lock(&self.caches);
        let mut out = Vec::with_capacity(caches.len());
        for (id, s) in caches.iter() {
            let now = s.cache.stats();
            let old = std::mem::replace(&mut *lock(&s.counted), now);
            let new = [
                ("hit", now.hits - old.hits),
                ("miss", now.misses - old.misses),
                ("stored", now.stored - old.stored),
                ("evicted", now.evicted - old.evicted),
            ];
            out.push(CacheNews {
                listener: *id,
                results: new,
                bytes: now.bytes,
            });
        }
        out
    }
}

/// The caches of the next snapshot.
#[derive(Default)]
pub(crate) struct NextCaches(HashMap<ListenerId, Stored>);

impl NextCaches {
    /// The cache of a listener.
    pub(crate) fn of(&self, id: ListenerId) -> Option<ListenerCache> {
        let s = self.0.get(&id)?;
        Some(ListenerCache {
            cache: Arc::clone(&s.cache),
            // A response that is still on its way for an earlier generation is stored under
            // that name.
            listener: format!("{}.{}", id.0, s.generation).into(),
        })
    }
}

/// Everything that decides what `l` answers, except the addresses of the backends.
fn content(snapshot: &GatewaySnapshot, l: &ListenerIr) -> Digest {
    #[derive(Serialize)]
    struct Content<'a> {
        listener: &'a ListenerIr,
        routes: Vec<fastwaf_gw_model::http::HttpRouteIr>,
        policies: Vec<&'a Digest>,
    }
    let service = |t: &mut HttpTargetIr| {
        if let HttpTargetIr::Service { endpoints, .. } = t
            && let Some(e) = snapshot.http_endpoints.get(endpoints)
        {
            let name = format!("{}/{}:{}", e.service.namespace, e.service.name, e.port);
            *endpoints = Digest::sha256(name.as_bytes());
        }
    };
    let routes = snapshot
        .http_routes
        .iter()
        .filter(|r| r.attachments.iter().any(|a| a.listener == l.id))
        .cloned()
        .map(|mut r| {
            for rule in &mut r.rules {
                if let HttpActionIr::Forward { backends } = &mut rule.action {
                    backends.iter_mut().for_each(|b| service(&mut b.target));
                }
                rule.features
                    .iter_mut()
                    .flat_map(|f| f.targets_mut())
                    .for_each(service);
            }
            r
        })
        .collect();
    let policies = snapshot.waf.iter().flat_map(|m| &m.objects);
    let content = Content {
        listener: l,
        routes,
        policies: policies.map(|o| &o.digest).collect(),
    };
    // It cannot fail; if it did, the cache would only be emptied each time.
    let bytes = serde_json::to_vec(&content)
        .unwrap_or_else(|_| snapshot.manifest.digest.to_string().into_bytes());
    Digest::sha256(&bytes)
}

fn header_name(name: &str) -> Result<HeaderName, String> {
    HeaderName::from_bytes(name.as_bytes()).map_err(|_| format!("header name {name:?}"))
}

fn header_names(names: &[String]) -> Result<Vec<HeaderName>, String> {
    names.iter().map(|n| header_name(n)).collect()
}

fn claim_headers(list: &[ClaimHeaderIr]) -> Result<Vec<ClaimHeader>, String> {
    list.iter()
        .map(|c| {
            Ok(ClaimHeader {
                claim: c.claim.clone(),
                header: header_name(&c.header)?,
            })
        })
        .collect()
}

fn algorithms(list: &[JwtAlgorithmIr]) -> Vec<JwtAlgorithm> {
    list.iter()
        .map(|a| match a {
            JwtAlgorithmIr::RS256 => JwtAlgorithm::RS256,
            JwtAlgorithmIr::RS384 => JwtAlgorithm::RS384,
            JwtAlgorithmIr::RS512 => JwtAlgorithm::RS512,
            JwtAlgorithmIr::PS256 => JwtAlgorithm::PS256,
            JwtAlgorithmIr::PS384 => JwtAlgorithm::PS384,
            JwtAlgorithmIr::PS512 => JwtAlgorithm::PS512,
            JwtAlgorithmIr::ES256 => JwtAlgorithm::ES256,
            JwtAlgorithmIr::ES384 => JwtAlgorithm::ES384,
            JwtAlgorithmIr::EdDSA => JwtAlgorithm::EdDSA,
        })
        .collect()
}

pub(crate) fn external(e: &ExternalIr, backend: Arc<Backend>) -> Result<Filter, String> {
    Ok(Filter::External(ExternalAuth {
        backend,
        path: e.path.clone(),
        request_headers: header_names(&e.request_headers)?,
        response_headers: header_names(&e.response_headers)?,
        sign_in: e.sign_in.clone(),
        return_parameter: e.return_parameter.clone(),
        timeout: Duration::from_millis(u64::from(e.timeout_ms)),
    }))
}

pub(crate) fn session_affinity(a: &SessionAffinityIr) -> Result<Filter, String> {
    let max_age = a.max_age_seconds.map(|s| Duration::from_secs(s.into()));
    let same_site = match a.same_site {
        SameSiteIr::Lax => SameSite::Lax,
        SameSiteIr::Strict => SameSite::Strict,
        SameSiteIr::None => SameSite::None,
    };
    SessionAffinity::new(&a.cookie_name, a.key.as_bytes(), max_age, same_site).map(Filter::Affinity)
}

pub(crate) fn cors(c: &CorsIr) -> Filter {
    Filter::Cors(Cors {
        allow_origins: c.allow_origins.clone(),
        allow_credentials: c.allow_credentials,
        allow_methods: c.allow_methods.clone(),
        allow_headers: c.allow_headers.clone(),
        expose_headers: c.expose_headers.clone(),
        max_age: c.max_age,
    })
}

pub(crate) fn web_socket(w: &WebSocketIr) -> Filter {
    let size = |v: u32| usize::try_from(v).unwrap_or(usize::MAX);
    Filter::WebSocket(WebSocketOptions {
        max_frame_bytes: size(w.max_frame_bytes),
        max_message_bytes: size(w.max_message_bytes),
    })
}

pub(crate) fn compression(c: &CompressionIr) -> Filter {
    let default = Compression::default();
    Filter::Compress(Compression {
        encodings: c
            .encodings
            .iter()
            .map(|e| match e {
                ContentCodingIr::Brotli => ContentCoding::Brotli,
                ContentCodingIr::Gzip => ContentCoding::Gzip,
            })
            .collect(),
        types: if c.types.is_empty() {
            default.types
        } else {
            c.types.clone()
        },
        min_bytes: u64::from(c.min_bytes),
        sensitive: c.sensitive,
    })
}

pub(crate) fn cache_rule(c: &CacheRuleIr) -> Result<Filter, String> {
    Ok(Filter::Cache(CacheRule {
        key_headers: header_names(&c.key_headers)?,
        ignore_headers: header_names(&c.ignore_headers)?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Anywhere;

    impl Connector for Anywhere {
        fn connect(&self, _: SocketAddr) -> ConnectFuture {
            Box::pin(async { Err(io::ErrorKind::ConnectionRefused.into()) })
        }
    }

    #[tokio::test]
    async fn own_requests_go_only_to_permitted_addresses() {
        let guard = Guarded {
            dial: Arc::new(Anywhere),
            permitted: ArcSwap::default(),
        };
        let kind = async |to: &str| {
            guard
                .connect(to.parse().unwrap())
                .await
                .err()
                .unwrap()
                .kind()
        };
        for private in [
            "127.0.0.1:443",
            "10.0.0.1:443",
            "[::1]:443",
            "[::ffff:10.0.0.1]:443",
        ] {
            assert_eq!(
                kind(private).await,
                io::ErrorKind::PermissionDenied,
                "{private}"
            );
        }
        assert_eq!(kind("8.8.8.8:443").await, io::ErrorKind::ConnectionRefused);
        guard.permitted.store(Arc::new(FetchIr {
            allowed_cidrs: vec!["10.0.0.0/24".parse().unwrap()],
        }));
        assert_eq!(kind("10.0.0.1:443").await, io::ErrorKind::ConnectionRefused);
    }
}
