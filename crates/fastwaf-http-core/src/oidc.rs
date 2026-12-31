//! Login at an OpenID Connect provider: the authorization code flow with PKCE, `state` and
//! `nonce`.
//!
//! The session lives in cookies that only the proxy can read and make: AES-256-GCM, a key per
//! purpose, `__Host-`, `Secure`, `HttpOnly`, `SameSite=Lax`. The proxy keeps none itself, so a
//! logout ends the session in the browser and at the provider, and a copied cookie is good
//! until the session has to be refreshed or ends.
//!
//! Like tokens, sessions are read before the inspection, and what follows from them happens
//! after it: a page is sent to the login, any other request gets 401. The callback and the
//! logout are paths of the rule itself, so its matches must cover them. The browser must reach
//! the proxy over HTTPS.
//!
//! All redirects back lead to the host of the request, so the login cannot be used to send
//! somebody elsewhere.

use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use arc_swap::ArcSwapOption;
use aws_lc_rs::aead::{AES_256_GCM, Aad, NONCE_LEN, Nonce, RandomizedNonceKey};
use aws_lc_rs::constant_time::verify_slices_are_equal;
use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::hkdf::{HKDF_SHA256, Salt};
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::header::{self, HeaderMap, HeaderValue};
use http::{Method, StatusCode};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, percent_decode_str, utf8_percent_encode};
use serde_json::{Map, Value, json};
use tokio::sync::watch;
use tokio::time::Instant;

use crate::canonical::RequestHead;
use crate::fetch::{Fetch, FetchRequest};
use crate::inspect::DenyResponse;
use crate::jwt::{
    AuthError, Authentication, ClaimHeader, Claims, JwtAlgorithm, JwtIssuer, JwtKeys, JwtVerifier,
    RemoteKeys, check_claim_headers, cookies, remove_cookies, unix_now,
};

/// The most of one cookie; browsers take 4096 bytes with name and attributes.
const CHUNK: usize = 3600;
const MAX_CHUNKS: usize = 4;
/// Time for the user to log in.
const LOGIN: u64 = 600;
/// Logins a browser has open at a time.
const MAX_LOGINS: usize = 5;
const MAX_RETURN: usize = 1500;
/// A session is refreshed this long before it expires.
const EARLY: u64 = 30;
/// The lifetime of refreshed tokens that do not tell theirs.
const DEFAULT_LIFETIME: u64 = 300;
/// How long the result of a refresh is given to requests with the old cookie.
const SHARED: Duration = Duration::from_secs(60);
const MAX_REFRESHES: usize = 4096;
const REDISCOVER: Duration = Duration::from_secs(3600);
const RETRY: Duration = Duration::from_secs(10);

/// The endpoints of a provider.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OidcEndpoints {
    /// Where the browser logs in.
    pub authorization: String,
    /// Where the proxy gets tokens.
    pub token: String,
    /// The signing keys.
    pub jwks: String,
    /// Where the browser logs out.
    pub end_session: Option<String>,
}

/// A client of an OpenID Connect provider.
#[derive(Clone)]
pub struct OidcConfig {
    /// The issuer, which is also where the endpoints are discovered.
    pub issuer: String,
    /// The endpoints, when they are not to be discovered.
    pub endpoints: Option<OidcEndpoints>,
    /// The client.
    pub client_id: String,
    /// Its secret, sent as `client_secret_basic`.
    pub client_secret: String,
    /// Scopes besides `openid`.
    pub scopes: Vec<String>,
    /// Algorithms of the ID token.
    pub algorithms: Vec<JwtAlgorithm>,
    /// Secrets for the cookies, 32 random bytes or more each. The first one seals, all of them
    /// open: a new key is put in front, and the old one is removed after
    /// [`Self::session_lifetime`].
    pub cookie_keys: Vec<Vec<u8>>,
    /// The name of the session cookie behind `__Host-`. Two logins on one host need two names.
    pub cookie_name: String,
    /// The path the provider sends the browser back to.
    pub callback_path: String,
    /// The path that ends the session.
    pub logout_path: String,
    /// The absolute URL the browser goes to after the logout; the provider must know it. The
    /// start page of the host when absent.
    pub after_logout: Option<String>,
    /// The longest time until the next login, also for a session that a rule with the same
    /// provider and client began. A session without a refresh token ends with its
    /// ID token.
    pub session_lifetime: Duration,
    /// Claims for the backend.
    pub claim_headers: Vec<ClaimHeader>,
    /// More claims to keep in the session, for the inspection. `iss` and `sub` always are.
    pub session_claims: Vec<String>,
    /// Sends the access token to the backend as `Authorization: Bearer`.
    pub forward_access_token: bool,
    /// Tolerance for the times in the ID token.
    pub clock_skew: Duration,
    /// Makes the requests to the provider.
    pub fetch: Arc<dyn Fetch>,
}

impl OidcConfig {
    /// A client with discovered endpoints, sessions of 8 hours, and the paths
    /// `/oauth2/callback` and `/oauth2/logout`.
    pub fn new(
        issuer: impl Into<String>,
        client_id: impl Into<String>,
        client_secret: impl Into<String>,
        cookie_keys: Vec<Vec<u8>>,
        fetch: Arc<dyn Fetch>,
    ) -> Self {
        OidcConfig {
            issuer: issuer.into(),
            endpoints: None,
            client_id: client_id.into(),
            client_secret: client_secret.into(),
            scopes: Vec::new(),
            algorithms: vec![JwtAlgorithm::RS256, JwtAlgorithm::ES256],
            cookie_keys,
            cookie_name: "fastwaf-session".into(),
            callback_path: "/oauth2/callback".into(),
            logout_path: "/oauth2/logout".into(),
            after_logout: None,
            session_lifetime: Duration::from_secs(8 * 3600),
            claim_headers: Vec::new(),
            session_claims: Vec::new(),
            forward_access_token: false,
            clock_skew: Duration::from_secs(30),
            fetch,
        }
    }
}

#[derive(Clone, Copy)]
enum Purpose {
    Session,
    Login,
}

/// A key for cookies.
struct Sealer {
    id: [u8; 4],
    session: RandomizedNonceKey,
    login: RandomizedNonceKey,
}

impl Sealer {
    fn new(secret: &[u8]) -> Result<Self, String> {
        if secret.len() < 32 {
            return Err("a cookie key has less than 32 bytes".into());
        }
        let prk = Salt::new(HKDF_SHA256, b"fastwaf oidc cookies").extract(secret);
        let failed = |_| "the cookie key cannot be used".to_owned();
        let key = |info: &'static [u8]| {
            let mut bytes = [0; 32];
            prk.expand(&[info], HKDF_SHA256)
                .and_then(|okm| okm.fill(&mut bytes))
                .and_then(|()| RandomizedNonceKey::new(&AES_256_GCM, &bytes))
                .map_err(failed)
        };
        let mut id = [0; 4];
        let hash = digest(&SHA256, &[b"fastwaf cookie key id", secret].concat());
        id.copy_from_slice(&hash.as_ref()[..4]);
        Ok(Sealer {
            id,
            session: key(b"session")?,
            login: key(b"login")?,
        })
    }

    fn key(&self, purpose: Purpose) -> &RandomizedNonceKey {
        match purpose {
            Purpose::Session => &self.session,
            Purpose::Login => &self.login,
        }
    }
}

/// What a session cookie holds.
#[derive(Clone)]
struct Session {
    claims: Arc<Claims>,
    /// When the tokens expire, in seconds since 1970.
    expires: u64,
    /// When the user has to log in again.
    ends: u64,
    /// When the user logged in; a cookie from before 0.5.1 does not tell.
    began: Option<u64>,
    refresh: Option<String>,
    access: Option<String>,
}

impl Session {
    fn write(&self) -> Value {
        json!({
            "c": self.claims.as_map(),
            "e": self.expires,
            "x": self.ends,
            "b": self.began,
            "r": self.refresh,
            "a": self.access,
        })
    }

    fn read(mut value: Value) -> Option<Self> {
        let text = |v: &Value| v.as_str().map(str::to_owned);
        let Value::Object(claims) = value["c"].take() else {
            return None;
        };
        Some(Session {
            claims: Arc::new(Claims::new(claims)),
            expires: value["e"].as_u64()?,
            ends: value["x"].as_u64()?,
            began: value["b"].as_u64(),
            refresh: text(&value["r"]),
            access: text(&value["a"]),
        })
    }
}

/// A provider whose endpoints are known.
struct Provider {
    endpoints: OidcEndpoints,
    verifier: Arc<JwtVerifier>,
    at: Instant,
}

#[derive(Clone)]
enum Refreshed {
    New(Box<Session>),
    /// The provider ended the session.
    Refused,
    Unavailable,
}

type Refresh = watch::Receiver<Option<Refreshed>>;

/// The login of a rule. Shared with other rules and with later route tables, so that what was
/// discovered is kept.
pub struct OidcLogin {
    config: OidcConfig,
    /// `__Host-` and the name.
    cookie: String,
    sealers: Vec<Sealer>,
    provider: ArcSwapOption<Provider>,
    /// The last discovery; held while one runs.
    asked: Arc<tokio::sync::Mutex<Option<Instant>>>,
    refreshes: Mutex<HashMap<Vec<u8>, (Instant, Refresh)>>,
}

impl fmt::Debug for OidcLogin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("OidcLogin")
            .field(&self.config.issuer)
            .finish()
    }
}

/// What a request with a login is about to do.
pub(crate) enum Visit {
    Pass(Box<Pass>),
    Login,
    Callback,
    Logout,
}

pub(crate) struct Pass(Session);

/// A request that may go on.
pub(crate) struct Admitted {
    session: Session,
    /// `Set-Cookie` for a session that was refreshed.
    pub(crate) cookies: Vec<HeaderValue>,
}

/// Whether the cookie `name` belongs to the login with the session cookie `cookie`.
pub(crate) fn owns(cookie: &str, name: &str) -> bool {
    let rest = name.strip_prefix(cookie);
    rest.is_some_and(|r| r.is_empty() || r.starts_with('.'))
}

fn now() -> u64 {
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
    let seconds = unix_now() as u64;
    seconds
}

fn random() -> Option<String> {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).ok()?;
    Some(URL_SAFE_NO_PAD.encode(bytes))
}

fn encode(text: &str) -> String {
    // Unreserved characters stay, because not every provider decodes the client's name.
    const RESERVED: &AsciiSet = &NON_ALPHANUMERIC
        .remove(b'-')
        .remove(b'.')
        .remove(b'_')
        .remove(b'~');
    utf8_percent_encode(text, RESERVED).to_string()
}

fn form(pairs: &[(&str, &str)]) -> String {
    let pairs = pairs.iter().map(|(n, v)| format!("{n}={}", encode(v)));
    pairs.collect::<Vec<_>>().join("&")
}

/// The parameters of a query; `None` when one is there twice or is not UTF-8.
fn parameters(query: &str) -> Option<HashMap<String, String>> {
    let mut out = HashMap::new();
    for pair in query.split('&').filter(|p| !p.is_empty()) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let decode = |t: &str| {
            let t = t.replace('+', " ");
            percent_decode_str(&t).decode_utf8().ok().map(String::from)
        };
        if out.insert(decode(name)?, decode(value)?).is_some() {
            return None;
        }
    }
    Some(out)
}

fn response(status: StatusCode, text: &'static str) -> DenyResponse {
    let mut out = DenyResponse::new(status);
    let no_store = HeaderValue::from_static("no-store");
    out.headers.insert(header::CACHE_CONTROL, no_store);
    if !text.is_empty() {
        let plain = HeaderValue::from_static("text/plain; charset=utf-8");
        out.headers.insert(header::CONTENT_TYPE, plain);
        out.body = Bytes::from_static(text.as_bytes());
    }
    out
}

fn unavailable() -> DenyResponse {
    response(
        StatusCode::SERVICE_UNAVAILABLE,
        "The login is not available. Try again later.\n",
    )
}

fn redirect(url: &str) -> DenyResponse {
    match HeaderValue::from_str(url) {
        Ok(url) => {
            let mut out = response(StatusCode::SEE_OTHER, "");
            out.headers.insert(header::LOCATION, url);
            out
        }
        Err(_) => response(StatusCode::BAD_REQUEST, ""),
    }
}

fn with_query(url: &str, query: &str) -> String {
    let separator = if url.contains('?') { '&' } else { '?' };
    format!("{url}{separator}{query}")
}

/// Whether the browser would show the answer as a page.
fn is_navigation(head: &RequestHead) -> bool {
    head.method == Method::GET
        && !head.websocket
        && match head.header("sec-fetch-mode") {
            Some(mode) => mode == "navigate",
            None => head
                .header("accept")
                .is_some_and(|a| a.contains("text/html")),
        }
}

impl OidcLogin {
    /// Checks the settings. The provider is first asked when somebody logs in.
    pub fn new(config: OidcConfig) -> Result<Arc<Self>, String> {
        let is_path = |p: &str| p.starts_with('/') && !p.contains(['?', '#']);
        let name = &config.cookie_name;
        let token = |b: u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
        if config.issuer.is_empty() || config.client_id.is_empty() {
            return Err("a login needs an issuer and a client".into());
        }
        if name.is_empty() || name.len() > 64 || !name.bytes().all(token) {
            return Err(format!("cookie name {name:?}"));
        }
        if !is_path(&config.callback_path)
            || !is_path(&config.logout_path)
            || config.callback_path == config.logout_path
        {
            return Err("the callback and the logout need two paths".into());
        }
        let url = config.after_logout.as_deref();
        if url.is_some_and(|u| !u.starts_with("https://")) {
            return Err("the URL after the logout is not https".into());
        }
        check_claim_headers(&config.claim_headers)?;
        let sealers = config.cookie_keys.iter().map(|k| Sealer::new(k));
        let sealers = sealers.collect::<Result<Vec<_>, _>>()?;
        if sealers.is_empty() {
            return Err("a login needs a cookie key".into());
        }
        let provider = match &config.endpoints {
            Some(endpoints) => Some(Arc::new(provider(&config, endpoints.clone())?)),
            None => None,
        };
        Ok(Arc::new(OidcLogin {
            cookie: format!("__Host-{name}"),
            sealers,
            provider: ArcSwapOption::new(provider),
            asked: Arc::default(),
            refreshes: Mutex::default(),
            config,
        }))
    }

    pub(crate) fn claim_headers(&self) -> &[ClaimHeader] {
        &self.config.claim_headers
    }

    /// Reads the session of a request.
    pub(crate) fn visit(&self, head: &RequestHead) -> (Visit, Authentication) {
        if head.path == self.config.callback_path {
            return (Visit::Callback, Authentication::None);
        }
        if head.path == self.config.logout_path {
            return (Visit::Logout, Authentication::None);
        }
        let failed = |e| (Visit::Login, Authentication::Failed(e));
        let Some(sealed) = self.session_cookie(&head.headers) else {
            return failed(AuthError::Missing);
        };
        let opened = self.open(Purpose::Session, &sealed);
        let Some(session) = opened.and_then(Session::read) else {
            return failed(AuthError::Malformed);
        };
        let now = now();
        if self.is_over(&session, now) || session.expires <= now && session.refresh.is_none() {
            return failed(AuthError::Expired);
        }
        let claims = Arc::clone(&session.claims);
        (
            Visit::Pass(Box::new(Pass(session))),
            Authentication::Verified(claims),
        )
    }

    /// Whether the user has to log in again. Rules with the same provider and client accept the
    /// sessions of each other, each for its own `session_lifetime` at most.
    fn is_over(&self, session: &Session, now: u64) -> bool {
        let longest = self.config.session_lifetime.as_secs();
        let own = match session.began {
            Some(began) => began.saturating_add(longest),
            None if session.ends.saturating_sub(now) > longest => now,
            None => session.ends,
        };
        session.ends.min(own) <= now
    }

    /// The name of the session cookie; the other cookies of the login start with it and a dot.
    pub(crate) fn cookie(&self) -> &str {
        &self.cookie
    }

    /// Does what `visit` found after the inspection. An error is the answer to the request.
    pub(crate) async fn proceed(
        self: &Arc<Self>,
        visit: Visit,
        head: &RequestHead,
    ) -> Result<Admitted, Box<DenyResponse>> {
        match visit {
            Visit::Login if is_navigation(head) => Err(Box::new(self.login(head).await)),
            Visit::Login => Err(Box::new(response(StatusCode::UNAUTHORIZED, ""))),
            Visit::Callback => Err(Box::new(self.callback(head).await)),
            Visit::Logout => Err(Box::new(self.logout(head).await)),
            Visit::Pass(pass) => {
                let session = pass.0;
                if session.refresh.is_none() || session.expires > now() + EARLY {
                    return Ok(Admitted {
                        session,
                        cookies: Vec::new(),
                    });
                }
                match self.refresh(&session).await {
                    Refreshed::New(session) => {
                        let cookies = self.session_cookies(&session, &head.headers);
                        Ok(Admitted {
                            session: *session,
                            cookies: cookies.unwrap_or_default(),
                        })
                    }
                    Refreshed::Unavailable if session.expires > now() => Ok(Admitted {
                        session,
                        cookies: Vec::new(),
                    }),
                    Refreshed::Unavailable => Err(Box::new(unavailable())),
                    Refreshed::Refused if is_navigation(head) => {
                        Err(Box::new(self.login(head).await))
                    }
                    Refreshed::Refused => Err(Box::new(response(StatusCode::UNAUTHORIZED, ""))),
                }
            }
        }
    }

    /// Prepares the headers of a request for the backend, which never sees the cookies of the
    /// login. On the other rules of the host [`RouteTable`](crate::RouteTable) removes them.
    pub(crate) fn admit(&self, admitted: &Admitted, headers: &mut HeaderMap) {
        remove_cookies(headers, |n| owns(&self.cookie, n));
        let claims = Some(&*admitted.session.claims);
        if !admitted.cookies.is_empty() {
            crate::jwt::write_claims(&self.config.claim_headers, claims, headers);
        }
        if self.config.forward_access_token {
            headers.remove(header::AUTHORIZATION);
            let token = admitted.session.access.as_ref();
            let value = token.and_then(|t| HeaderValue::from_str(&format!("Bearer {t}")).ok());
            if let Some(value) = value {
                headers.insert(header::AUTHORIZATION, value);
            }
        }
    }

    fn aad(&self) -> Aad<Vec<u8>> {
        let parts = [&self.config.issuer, "\0", &self.config.client_id];
        Aad::from(parts.concat().into_bytes())
    }

    fn seal(&self, purpose: Purpose, value: &Value) -> Option<String> {
        let sealer = self.sealers.first()?;
        let mut data = value.to_string().into_bytes();
        let nonce = sealer
            .key(purpose)
            .seal_in_place_append_tag(self.aad(), &mut data)
            .ok()?;
        let out = [&sealer.id[..], nonce.as_ref(), &data].concat();
        Some(URL_SAFE_NO_PAD.encode(out))
    }

    fn open(&self, purpose: Purpose, text: &str) -> Option<Value> {
        let data = URL_SAFE_NO_PAD.decode(text).ok()?;
        let (id, rest) = data.split_first_chunk::<4>()?;
        let (nonce, sealed) = rest.split_first_chunk::<NONCE_LEN>()?;
        self.sealers.iter().filter(|s| s.id == *id).find_map(|s| {
            let mut sealed = sealed.to_vec();
            let nonce = Nonce::assume_unique_for_key(*nonce);
            let key = s.key(purpose);
            let plain = key.open_in_place(nonce, self.aad(), &mut sealed).ok()?;
            serde_json::from_slice(plain).ok()
        })
    }

    fn chunk_name(&self, i: usize) -> String {
        match i {
            0 => self.cookie.clone(),
            _ => format!("{}.{i}", self.cookie),
        }
    }

    fn session_cookie(&self, headers: &HeaderMap) -> Option<String> {
        let sent: HashMap<&str, &str> = cookies(headers).collect();
        let mut out = String::new();
        for i in 0..MAX_CHUNKS {
            match sent.get(self.chunk_name(i).as_str()) {
                Some(part) => out.push_str(part),
                None => break,
            }
        }
        Some(out).filter(|o| !o.is_empty())
    }

    fn set_cookie(name: &str, value: &str, seconds: u64) -> Option<HeaderValue> {
        let attributes = "Path=/; Secure; HttpOnly; SameSite=Lax";
        let text = format!("{name}={value}; {attributes}; Max-Age={seconds}");
        HeaderValue::from_str(&text).ok()
    }

    /// The cookies of a session, and the end of those it does not need any more. `None` when it
    /// is too big.
    fn session_cookies(&self, session: &Session, sent: &HeaderMap) -> Option<Vec<HeaderValue>> {
        let sealed = self.seal(Purpose::Session, &session.write())?;
        let chunks: Vec<&[u8]> = sealed.as_bytes().chunks(CHUNK).collect();
        if chunks.len() > MAX_CHUNKS {
            return None;
        }
        let left = session.ends.saturating_sub(now());
        let mut out = Vec::new();
        for (i, chunk) in chunks.iter().enumerate() {
            let value = std::str::from_utf8(chunk).ok()?;
            out.push(Self::set_cookie(&self.chunk_name(i), value, left)?);
        }
        for i in chunks.len()..MAX_CHUNKS {
            let name = self.chunk_name(i);
            if cookies(sent).any(|(n, _)| n == name) {
                out.push(Self::set_cookie(&name, "", 0)?);
            }
        }
        Some(out)
    }

    fn login_name(&self, state: &str) -> String {
        let hash = digest(&SHA256, state.as_bytes());
        let id = URL_SAFE_NO_PAD.encode(&hash.as_ref()[..9]);
        format!("{}.login-{id}", self.cookie)
    }

    fn redirect_uri(&self, head: &RequestHead) -> String {
        format!("https://{}{}", head.authority, self.config.callback_path)
    }

    /// Sends the browser to the provider.
    async fn login(self: &Arc<Self>, head: &RequestHead) -> DenyResponse {
        let Some(provider) = self.provider().await else {
            return unavailable();
        };
        let (Some(state), Some(nonce), Some(verifier)) = (random(), random(), random()) else {
            return unavailable();
        };
        let back = Some(head.target()).filter(|t| t.len() <= MAX_RETURN);
        let login = json!({
            "s": state,
            "n": nonce,
            "v": verifier,
            "b": back.unwrap_or_else(|| "/".into()),
            "t": now(),
        });
        let name = self.login_name(&state);
        let sealed = self.seal(Purpose::Login, &login);
        let Some(cookie) = sealed.and_then(|v| Self::set_cookie(&name, &v, LOGIN)) else {
            return unavailable();
        };
        let mut scope = vec!["openid"];
        let more = self.config.scopes.iter().map(String::as_str);
        scope.extend(more.filter(|s| *s != "openid"));
        let challenge = URL_SAFE_NO_PAD.encode(digest(&SHA256, verifier.as_bytes()));
        let query = form(&[
            ("response_type", "code"),
            ("client_id", &self.config.client_id),
            ("redirect_uri", &self.redirect_uri(head)),
            ("scope", &scope.join(" ")),
            ("state", &state),
            ("nonce", &nonce),
            ("code_challenge", &challenge),
            ("code_challenge_method", "S256"),
        ]);
        let mut out = redirect(&with_query(&provider.endpoints.authorization, &query));
        let prefix = format!("{}.login-", self.cookie);
        let open = cookies(&head.headers).filter(|(n, _)| n.starts_with(&prefix));
        let open: Vec<&str> = open.map(|(n, _)| n).collect();
        if open.len() >= MAX_LOGINS {
            for name in open {
                out.headers
                    .extend(Self::set_cookie(name, "", 0).map(|c| (header::SET_COOKIE, c)));
            }
        }
        out.headers.append(header::SET_COOKIE, cookie);
        out
    }

    async fn callback(self: &Arc<Self>, head: &RequestHead) -> DenyResponse {
        const AGAIN: &str = "The login did not succeed. Open the page again.\n";
        let given = parameters(head.query.as_deref().unwrap_or_default()).unwrap_or_default();
        let state = given.get("state").map(String::as_str).unwrap_or_default();
        let name = self.login_name(state);
        let sealed = cookies(&head.headers).find(|(n, _)| *n == name);
        let login = sealed.and_then(|(_, v)| self.open(Purpose::Login, v));
        let text = |login: &Value, name: &str| login[name].as_str().map(str::to_owned);
        let login = login.filter(|login| {
            let ours = text(login, "s").unwrap_or_default();
            verify_slices_are_equal(ours.as_bytes(), state.as_bytes()).is_ok()
                && login["t"].as_u64().is_some_and(|t| t + LOGIN > now())
        });
        let Some(login) = login.filter(|_| head.method == Method::GET) else {
            return response(StatusCode::BAD_REQUEST, AGAIN);
        };
        let done = |mut out: DenyResponse| {
            let end = Self::set_cookie(&name, "", 0);
            out.headers.extend(end.map(|c| (header::SET_COOKIE, c)));
            out
        };
        let foreign = given.get("iss").is_some_and(|i| *i != self.config.issuer);
        let Some(code) = given.get("code").filter(|_| !foreign) else {
            return done(response(StatusCode::FORBIDDEN, AGAIN));
        };
        let (Some(nonce), Some(verifier), Some(back)) =
            (text(&login, "n"), text(&login, "v"), text(&login, "b"))
        else {
            return done(response(StatusCode::BAD_REQUEST, AGAIN));
        };
        let redirect_uri = self.redirect_uri(head);
        let grant = [
            ("grant_type", "authorization_code"),
            ("code", code.as_str()),
            ("redirect_uri", &redirect_uri),
            ("code_verifier", &verifier),
        ];
        let tokens = match self.tokens(&grant).await {
            Ok(tokens) => tokens,
            Err(Refreshed::Refused) => return done(response(StatusCode::FORBIDDEN, AGAIN)),
            Err(_) => return done(unavailable()),
        };
        let began = now();
        let ends = began + self.config.session_lifetime.as_secs();
        let session = tokens.session(self, (Some(began), ends), |claims| {
            claims.text("nonce") == Some(nonce.as_str())
        });
        let session = match session.await {
            Ok(session) => session,
            Err(AuthError::Unavailable) => return done(unavailable()),
            Err(_) => return done(response(StatusCode::FORBIDDEN, AGAIN)),
        };
        let Some(cookies) = self.session_cookies(&session, &head.headers) else {
            let text = "The session is too big for cookies.\n";
            return done(response(StatusCode::BAD_GATEWAY, text));
        };
        let back = if back.starts_with('/') { &back } else { "/" };
        let mut out = redirect(&format!("https://{}{back}", head.authority));
        for cookie in cookies {
            out.headers.append(header::SET_COOKIE, cookie);
        }
        done(out)
    }

    async fn logout(self: &Arc<Self>, head: &RequestHead) -> DenyResponse {
        // Another site must not end the session of its visitor.
        if head.header("sec-fetch-site") == Some("cross-site") {
            return response(StatusCode::FORBIDDEN, "");
        }
        let provider = self.provider().await;
        let end_session = provider.and_then(|p| p.endpoints.end_session.clone());
        let start = format!("https://{}/", head.authority);
        let after = self.config.after_logout.as_ref();
        let url = match end_session {
            Some(url) => {
                let mut query = vec![("client_id", self.config.client_id.as_str())];
                query.extend(after.map(|u| ("post_logout_redirect_uri", u.as_str())));
                with_query(&url, &form(&query))
            }
            None => after.unwrap_or(&start).clone(),
        };
        let mut out = redirect(&url);
        for (name, _) in cookies(&head.headers).filter(|(n, _)| owns(&self.cookie, n)) {
            out.headers
                .extend(Self::set_cookie(name, "", 0).map(|c| (header::SET_COOKIE, c)));
        }
        out
    }

    /// The provider, asked for its endpoints when that is due.
    async fn provider(self: &Arc<Self>) -> Option<Arc<Provider>> {
        let fresh =
            |p: &Arc<Provider>| self.config.endpoints.is_some() || p.at.elapsed() < REDISCOVER;
        if let Some(provider) = self.provider.load_full().filter(fresh) {
            return Some(provider);
        }
        let mut asked = Arc::clone(&self.asked).lock_owned().await;
        let known = self.provider.load_full();
        if known.as_ref().is_some_and(fresh) || asked.is_some_and(|at| at.elapsed() < RETRY) {
            return known;
        }
        *asked = Some(Instant::now());
        let me = Arc::clone(self);
        // In a task of its own, so that a client that leaves does not stop it.
        let task = tokio::spawn(async move {
            if let Some(found) = me.discover().await {
                me.provider.store(Some(Arc::new(found)));
            }
            drop(asked);
        });
        let _ = task.await;
        self.provider.load_full()
    }

    async fn discover(&self) -> Option<Provider> {
        let base = self.config.issuer.trim_end_matches('/');
        let url = format!("{base}/.well-known/openid-configuration");
        let answer = self
            .config
            .fetch
            .fetch(FetchRequest::get(&url))
            .await
            .ok()?;
        if !answer.status.is_success() {
            return None;
        }
        let found: Value = serde_json::from_slice(&answer.body).ok()?;
        if found["issuer"].as_str() != Some(self.config.issuer.as_str()) {
            return None;
        }
        // A provider that is trusted over TLS does not send anybody to a place without it.
        let secure = self.config.issuer.starts_with("https://");
        let url = |name: &str| {
            let url = found[name].as_str()?;
            (url.starts_with("https://") || !secure && url.starts_with("http://"))
                .then(|| url.to_owned())
        };
        let endpoints = OidcEndpoints {
            authorization: url("authorization_endpoint")?,
            token: url("token_endpoint")?,
            jwks: url("jwks_uri")?,
            end_session: url("end_session_endpoint"),
        };
        let known = self.provider.load_full();
        if let Some(known) = known.filter(|k| k.endpoints.jwks == endpoints.jwks) {
            return Some(Provider {
                endpoints,
                verifier: Arc::clone(&known.verifier),
                at: Instant::now(),
            });
        }
        provider(&self.config, endpoints).ok()
    }

    async fn tokens(self: &Arc<Self>, grant: &[(&str, &str)]) -> Result<Tokens, Refreshed> {
        let provider = self.provider().await.ok_or(Refreshed::Unavailable)?;
        let (id, secret) = (&self.config.client_id, &self.config.client_secret);
        let basic = STANDARD.encode(format!("{}:{}", encode(id), encode(secret)));
        let mut request = FetchRequest::get(&provider.endpoints.token);
        request.method = Method::POST;
        request.body = form(grant).into();
        let kind = HeaderValue::from_static("application/x-www-form-urlencoded");
        request.headers.insert(header::CONTENT_TYPE, kind);
        let basic = HeaderValue::from_str(&format!("Basic {basic}"));
        let basic = basic.map_err(|_| Refreshed::Unavailable)?;
        request.headers.insert(header::AUTHORIZATION, basic);
        let answer = self.config.fetch.fetch(request).await;
        let answer = answer.map_err(|_| Refreshed::Unavailable)?;
        let value: Value = serde_json::from_slice(&answer.body).unwrap_or_default();
        if !answer.status.is_success() {
            // Anything else is a problem of the provider or of the configuration.
            return Err(if value["error"] == "invalid_grant" {
                Refreshed::Refused
            } else {
                Refreshed::Unavailable
            });
        }
        let text = |name: &str| value[name].as_str().map(str::to_owned);
        Ok(Tokens {
            verifier: Arc::clone(&provider.verifier),
            id: text("id_token"),
            access: text("access_token"),
            refresh: text("refresh_token"),
            lifetime: value["expires_in"].as_u64(),
        })
    }

    /// Refreshes a session. Requests that come together with the same cookie share one
    /// refresh, because a refresh token may only be good once.
    async fn refresh(self: &Arc<Self>, session: &Session) -> Refreshed {
        let Some(token) = session.refresh.clone() else {
            return Refreshed::Refused;
        };
        let id = digest(&SHA256, token.as_bytes()).as_ref().to_vec();
        let mut waiting = {
            let mut all = self
                .refreshes
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if let Some((_, running)) = all.get(&id).filter(|(at, _)| at.elapsed() < SHARED) {
                running.clone()
            } else {
                all.retain(|_, (at, _)| at.elapsed() < SHARED);
                if all.len() >= MAX_REFRESHES {
                    return Refreshed::Unavailable;
                }
                let (send, receive) = watch::channel(None);
                all.insert(id.clone(), (Instant::now(), receive.clone()));
                let (me, old) = (Arc::clone(self), session.clone());
                tokio::spawn(async move {
                    let result = me.renew(&old, &token).await;
                    if matches!(result, Refreshed::Unavailable) {
                        let mut all = me.refreshes.lock().unwrap_or_else(PoisonError::into_inner);
                        all.remove(&id);
                    }
                    let _ = send.send(Some(result));
                });
                receive
            }
        };
        let result = waiting.wait_for(Option::is_some).await;
        let result = result.ok().and_then(|r| r.clone());
        result.unwrap_or(Refreshed::Unavailable)
    }

    async fn renew(self: &Arc<Self>, old: &Session, token: &str) -> Refreshed {
        let grant = [("grant_type", "refresh_token"), ("refresh_token", token)];
        let mut tokens = match self.tokens(&grant).await {
            Ok(tokens) => tokens,
            Err(failed) => return failed,
        };
        let refresh = tokens.refresh.take().or_else(|| old.refresh.clone());
        if tokens.id.is_none() {
            let lifetime = tokens.lifetime.unwrap_or(DEFAULT_LIFETIME);
            return Refreshed::New(Box::new(Session {
                claims: Arc::clone(&old.claims),
                expires: now() + lifetime,
                ends: old.ends,
                began: old.began,
                refresh,
                access: tokens.access.filter(|_| self.config.forward_access_token),
            }));
        }
        tokens.refresh = refresh;
        let same = |c: &Claims| c.subject() == old.claims.subject();
        match tokens.session(self, (old.began, old.ends), same).await {
            Ok(session) => Refreshed::New(Box::new(session)),
            Err(AuthError::Unavailable) => Refreshed::Unavailable,
            Err(_) => Refreshed::Refused,
        }
    }
}

fn provider(config: &OidcConfig, endpoints: OidcEndpoints) -> Result<Provider, String> {
    let keys = RemoteKeys::new(endpoints.jwks.clone(), Arc::clone(&config.fetch));
    let verifier = JwtVerifier::new(JwtIssuer {
        issuer: config.issuer.clone(),
        audiences: vec![config.client_id.clone()],
        algorithms: config.algorithms.clone(),
        keys: JwtKeys::Remote(keys),
        clock_skew: config.clock_skew,
    })?;
    Ok(Provider {
        endpoints,
        verifier,
        at: Instant::now(),
    })
}

struct Tokens {
    verifier: Arc<JwtVerifier>,
    id: Option<String>,
    access: Option<String>,
    refresh: Option<String>,
    lifetime: Option<u64>,
}

impl Tokens {
    /// The session of a valid ID token that also passes `check`.
    async fn session(
        self,
        login: &OidcLogin,
        (began, ends): (Option<u64>, u64),
        check: impl FnOnce(&Claims) -> bool,
    ) -> Result<Session, AuthError> {
        let config = &login.config;
        let id = self.id.ok_or(AuthError::Missing)?;
        let claims = self.verifier.verify(&id).await?;
        let party = claims.get("azp");
        let several = claims.get("aud").and_then(Value::as_array);
        let several = several.is_some_and(|a| a.len() > 1);
        if party.map_or(several, |p| *p != config.client_id.as_str()) {
            return Err(AuthError::Audience);
        }
        if claims.subject().is_none_or(str::is_empty) || !check(&claims) {
            return Err(AuthError::Malformed);
        }
        #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
        let expires = claims.get("exp").and_then(Value::as_f64).unwrap_or(0.0) as u64;
        let expires = match (&self.refresh, self.lifetime) {
            (Some(_), Some(lifetime)) => expires.min(now() + lifetime),
            _ => expires,
        };
        let mut kept = Map::new();
        let wanted = config.claim_headers.iter().map(|c| &c.claim);
        let wanted = wanted.chain(&config.session_claims).map(String::as_str);
        for name in ["iss", "sub"].into_iter().chain(wanted) {
            if let Some(value) = claims.get(name) {
                kept.insert(name.to_owned(), value.clone());
            }
        }
        Ok(Session {
            claims: Arc::new(Claims::new(kept)),
            expires,
            ends,
            began,
            refresh: self.refresh,
            access: self.access.filter(|_| config.forward_access_token),
        })
    }
}
