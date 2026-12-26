//! Verification of JSON Web Tokens (RFC 7519, with the practices of RFC 8725).
//!
//! A token is verified before the inspection of its request, so that the
//! [`Inspector`](crate::Inspector) sees the verified claims, or why there are none, in
//! [`RequestHead::authentication`](crate::RequestHead::authentication). The refusal itself is
//! sent after the inspection has allowed the request.
//!
//! Only asymmetric signatures are supported. The algorithm must be in the issuer's list and fit
//! the type, the curve and the declared use of the key; what the token says about its own key
//! besides `kid` is ignored, and one with critical extensions is refused.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use http::StatusCode;
use http::header::{self, HeaderMap, HeaderName, HeaderValue};
use serde_json::{Map, Value};
use tokio::sync::Mutex;
use tokio::time::Instant;

use crate::fetch::{Fetch, FetchRequest};
use crate::inspect::DenyResponse;

const MAX_TOKEN: usize = 16 * 1024;
const MAX_KEYS: usize = 100;
/// Keys tried for one token.
const MAX_TRIES: usize = 4;
const MAX_SKEW: Duration = Duration::from_secs(300);
/// The longest header made from a claim.
const MAX_CLAIM_HEADER: usize = 4096;

/// A signature algorithm.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum JwtAlgorithm {
    RS256,
    RS384,
    RS512,
    PS256,
    PS384,
    PS512,
    ES256,
    ES384,
    /// Ed25519.
    EdDSA,
}

impl JwtAlgorithm {
    /// The algorithm with this name in the registry of JOSE.
    pub fn from_name(name: &str) -> Option<Self> {
        Some(match name {
            "RS256" => JwtAlgorithm::RS256,
            "RS384" => JwtAlgorithm::RS384,
            "RS512" => JwtAlgorithm::RS512,
            "PS256" => JwtAlgorithm::PS256,
            "PS384" => JwtAlgorithm::PS384,
            "PS512" => JwtAlgorithm::PS512,
            "ES256" => JwtAlgorithm::ES256,
            "ES384" => JwtAlgorithm::ES384,
            "EdDSA" => JwtAlgorithm::EdDSA,
            _ => return None,
        })
    }
}

/// Where the keys of an issuer come from.
#[derive(Clone)]
pub enum JwtKeys {
    /// A JSON Web Key Set.
    Inline(String),
    /// The URL of one.
    Remote(RemoteKeys),
}

/// A JSON Web Key Set that is fetched when it is first needed and kept.
#[derive(Clone)]
pub struct RemoteKeys {
    /// The URL.
    pub url: String,
    /// Makes the requests.
    pub fetch: Arc<dyn Fetch>,
    /// The age at which the set is fetched again, while the old one is still used.
    pub refresh: Duration,
    /// The least time between two requests, also when tokens name unknown keys.
    pub min_interval: Duration,
    /// How long a set is used when it cannot be fetched again.
    pub max_stale: Duration,
}

impl RemoteKeys {
    /// Refresh after 5 minutes, at most one request in 10 seconds, no use after 24 hours.
    pub fn new(url: impl Into<String>, fetch: Arc<dyn Fetch>) -> Self {
        RemoteKeys {
            url: url.into(),
            fetch,
            refresh: Duration::from_secs(300),
            min_interval: Duration::from_secs(10),
            max_stale: Duration::from_secs(24 * 3600),
        }
    }
}

/// An issuer of tokens, and what its tokens must look like.
#[derive(Clone)]
pub struct JwtIssuer {
    /// The exact `iss`.
    pub issuer: String,
    /// One of these must be in `aud`. Not empty.
    pub audiences: Vec<String>,
    /// The algorithms to accept. Not empty.
    pub algorithms: Vec<JwtAlgorithm>,
    /// The keys.
    pub keys: JwtKeys,
    /// Tolerance for `exp`, `nbf` and `iat`; at most 5 minutes.
    pub clock_skew: Duration,
}

/// Why a request has no verified claims.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum AuthError {
    /// There is no token or session, and the rule wants one.
    #[error("no credentials")]
    Missing,
    /// Not a token, or one with a part that is not supported.
    #[error("malformed token")]
    Malformed,
    /// Another issuer.
    #[error("unknown issuer")]
    Issuer,
    /// For somebody else.
    #[error("wrong audience")]
    Audience,
    /// `exp` is over, missing or no number.
    #[error("expired")]
    Expired,
    /// `nbf` or `iat` is in the future.
    #[error("not valid yet")]
    NotYetValid,
    /// An algorithm that is not in the list or does not fit the key.
    #[error("algorithm not allowed")]
    Algorithm,
    /// No key with this `kid`.
    #[error("unknown key")]
    UnknownKey,
    /// The signature does not match.
    #[error("wrong signature")]
    Signature,
    /// The keys or another part of the identity provider could not be reached.
    #[error("the identity provider is not available")]
    Unavailable,
}

/// What the gateway knows about who sent a request.
#[derive(Clone, Debug, Default)]
pub enum Authentication {
    /// The rule does not ask, or the credentials are optional and there are none.
    #[default]
    None,
    /// Verified claims.
    Verified(Arc<Claims>),
    /// The request will be refused, or sent to the login, after the inspection.
    Failed(AuthError),
}

impl Authentication {
    /// The verified claims.
    pub fn claims(&self) -> Option<&Claims> {
        match self {
            Authentication::Verified(claims) => Some(claims),
            _ => None,
        }
    }
}

/// The claims of a verified token.
#[derive(Clone, PartialEq, Eq)]
pub struct Claims(Map<String, Value>);

impl fmt::Debug for Claims {
    /// Without the values, which may be personal data.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_set().entries(self.0.keys()).finish()
    }
}

impl Claims {
    pub(crate) fn new(claims: Map<String, Value>) -> Self {
        Claims(claims)
    }

    pub(crate) fn as_map(&self) -> &Map<String, Value> {
        &self.0
    }

    /// A claim by name. A name that is not there is read as a path: `realm.roles` is `roles`
    /// inside of `realm`.
    pub fn get(&self, name: &str) -> Option<&Value> {
        self.0.get(name).or_else(|| {
            let mut parts = name.split('.');
            let first = self.0.get(parts.next()?)?;
            parts.try_fold(first, |v, part| v.as_object()?.get(part))
        })
    }

    /// A claim that is a string.
    pub fn text(&self, name: &str) -> Option<&str> {
        self.get(name)?.as_str()
    }

    /// `iss`.
    pub fn issuer(&self) -> Option<&str> {
        self.text("iss")
    }

    /// `sub`.
    pub fn subject(&self) -> Option<&str> {
        self.text("sub")
    }

    /// Text as it is, everything else as JSON without spaces.
    fn header(&self, name: &str) -> Option<HeaderValue> {
        let text = match self.get(name)? {
            Value::Null => return None,
            Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        if text.len() > MAX_CLAIM_HEADER {
            return None;
        }
        HeaderValue::from_bytes(text.as_bytes()).ok()
    }
}

/// A claim and the request header it is written to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimHeader {
    /// The claim, as in [`Claims::get`].
    pub claim: String,
    /// The header. What the client sends under this name never reaches the inspection or a
    /// backend, not even when there is no claim.
    pub header: HeaderName,
}

pub(crate) fn check_claim_headers(headers: &[ClaimHeader]) -> Result<(), String> {
    let reserved = headers.iter().map(|c| &c.header).find(|n| {
        crate::headers::is_reserved(n)
            || **n == header::COOKIE
            || **n == header::AUTHORIZATION
            || n.as_str().starts_with("x-forwarded-")
    });
    reserved.map_or(Ok(()), |n| Err(format!("claim in the header {n}")))
}

/// Replaces the headers made from claims. A name with `_` for `-` counts as the same one,
/// because some backends cannot tell them apart.
pub(crate) fn write_claims(
    config: &[ClaimHeader],
    claims: Option<&Claims>,
    headers: &mut HeaderMap,
) {
    if config.is_empty() {
        return;
    }
    let plain = |n: &HeaderName| n.as_str().replace('_', "-");
    let ours: Vec<String> = config.iter().map(|c| plain(&c.header)).collect();
    let sent: Vec<HeaderName> = headers
        .keys()
        .filter(|n| ours.contains(&plain(n)))
        .cloned()
        .collect();
    for name in sent {
        headers.remove(name);
    }
    for c in config {
        if let Some(value) = claims.and_then(|claims| claims.header(&c.claim)) {
            headers.insert(c.header.clone(), value);
        }
    }
}

/// Where a request has its token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TokenSource {
    /// `Authorization: Bearer`.
    Bearer,
    /// The whole value of another header.
    Header(HeaderName),
    /// A cookie.
    Cookie(String),
}

/// Demands or reads a token on the requests of a rule. CORS preflights, which cannot have one,
/// are answered without.
#[derive(Clone)]
pub struct JwtRule {
    /// The issuers; the `iss` of the token chooses. Shared with other rules and with later
    /// route tables, so that keys are fetched once.
    pub issuers: Vec<Arc<JwtVerifier>>,
    /// Where to look; the first place with something in it counts.
    pub sources: Vec<TokenSource>,
    /// Lets a request without a token pass. A bad token is refused all the same.
    pub optional: bool,
    /// Claims for the backend.
    pub claim_headers: Vec<ClaimHeader>,
    /// Sends the token on to the backend.
    pub forward_token: bool,
}

impl JwtRule {
    /// Tokens in `Authorization`, required and forwarded.
    pub fn new(issuers: Vec<Arc<JwtVerifier>>) -> Self {
        JwtRule {
            issuers,
            sources: vec![TokenSource::Bearer],
            optional: false,
            claim_headers: Vec::new(),
            forward_token: true,
        }
    }

    pub(crate) fn check(&self) -> Result<(), String> {
        if self.issuers.is_empty() || self.sources.is_empty() {
            return Err("tokens without an issuer or a source".into());
        }
        for (i, issuer) in self.issuers.iter().enumerate() {
            let name = &issuer.config.issuer;
            if self.issuers[..i].iter().any(|o| o.config.issuer == *name) {
                return Err(format!("two settings for the issuer {name:?}"));
            }
        }
        check_claim_headers(&self.claim_headers)
    }

    pub(crate) async fn authenticate(&self, headers: &HeaderMap) -> Authentication {
        let mut found = Ok(None);
        for source in &self.sources {
            found = source.read(headers);
            if !matches!(found, Ok(None)) {
                break;
            }
        }
        let checked = match found {
            Ok(None) if self.optional => return Authentication::None,
            Ok(None) => Err(AuthError::Missing),
            Ok(Some(token)) => self.verify(token).await,
            Err(e) => Err(e),
        };
        match checked {
            Ok(claims) => Authentication::Verified(Arc::new(claims)),
            Err(e) => Authentication::Failed(e),
        }
    }

    async fn verify(&self, token: &str) -> Result<Claims, AuthError> {
        let parsed = Parsed::read(token)?;
        let named = parsed.claims.issuer();
        let issuer = self
            .issuers
            .iter()
            .find(|i| Some(i.config.issuer.as_str()) == named);
        issuer.ok_or(AuthError::Issuer)?.check(parsed).await
    }

    /// Removes the token from a request that goes to the backend. A forwarded token is the one
    /// that was verified; those in the other places were not, so they are removed too.
    pub(crate) fn hide_token(&self, headers: &mut HeaderMap) {
        let used = self
            .sources
            .iter()
            .position(|s| !matches!(s.read(headers), Ok(None)))
            .filter(|_| self.forward_token);
        for (i, source) in self.sources.iter().enumerate() {
            let empty = matches!(source.read(headers), Ok(None));
            if self.forward_token && (Some(i) == used || empty) {
                continue;
            }
            match source {
                TokenSource::Bearer => {
                    headers.remove(header::AUTHORIZATION);
                }
                TokenSource::Header(name) => {
                    headers.remove(name);
                }
                TokenSource::Cookie(name) => remove_cookies(headers, |n| n == name),
            }
        }
    }
}

impl TokenSource {
    fn read<'a>(&self, headers: &'a HeaderMap) -> Result<Option<&'a str>, AuthError> {
        let one = |name: &HeaderName| {
            let mut values = headers.get_all(name).iter();
            match (values.next(), values.next()) {
                (None, _) => Ok(None),
                (Some(v), None) => v.to_str().map(Some).map_err(|_| AuthError::Malformed),
                _ => Err(AuthError::Malformed),
            }
        };
        match self {
            TokenSource::Bearer => {
                let bearer = one(&header::AUTHORIZATION)?.and_then(|v| {
                    let scheme = v.get(..6)?;
                    scheme.eq_ignore_ascii_case("bearer").then(|| &v[6..])
                });
                match bearer.map(|rest| (rest, rest.as_bytes().first())) {
                    None => Ok(None),
                    Some((rest, Some(b' '))) => Ok(Some(rest.trim_matches(' '))),
                    // Another scheme that starts alike.
                    Some((_, Some(b))) if b.is_ascii_alphanumeric() || *b == b'-' => Ok(None),
                    // A lenient backend might find a token here.
                    Some(_) => Err(AuthError::Malformed),
                }
            }
            TokenSource::Header(name) => one(name),
            TokenSource::Cookie(name) => {
                let own = |(n, v): (&'a [u8], &'a [u8])| (n == name.as_bytes()).then_some(v);
                let mut values = raw_cookies(headers).filter_map(own);
                match (values.next(), values.next()) {
                    (_, Some(_)) => Err(AuthError::Malformed),
                    (None, None) => Ok(None),
                    (Some(v), None) => std::str::from_utf8(v)
                        .map(Some)
                        .map_err(|_| AuthError::Malformed),
                }
            }
        }
    }
}

/// Every cookie by itself, so that one with other bytes does not hide the rest.
fn raw_cookies(headers: &HeaderMap) -> impl Iterator<Item = (&[u8], &[u8])> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b';'))
        .filter_map(|c| {
            let at = c.iter().position(|b| *b == b'=')?;
            Some((c[..at].trim_ascii(), c[at + 1..].trim_ascii()))
        })
}

pub(crate) fn cookies(headers: &HeaderMap) -> impl Iterator<Item = (&str, &str)> {
    raw_cookies(headers).filter_map(|(n, v)| {
        let text = |b| std::str::from_utf8(b).ok();
        Some((text(n)?, text(v)?))
    })
}

pub(crate) fn remove_cookies(headers: &mut HeaderMap, unwanted: impl Fn(&str) -> bool) {
    let values: Vec<HeaderValue> = headers.get_all(header::COOKIE).iter().cloned().collect();
    headers.remove(header::COOKIE);
    for value in values {
        let mut kept = Vec::new();
        for cookie in value.as_bytes().split(|b| *b == b';') {
            let name = cookie.split(|b| *b == b'=').next().unwrap_or_default();
            let name = std::str::from_utf8(name).unwrap_or_default().trim();
            if !unwanted(name) {
                kept.push(cookie.trim_ascii());
            }
        }
        if let Ok(value) = HeaderValue::from_bytes(&kept.join(&b"; "[..]))
            && !value.is_empty()
        {
            headers.append(header::COOKIE, value);
        }
    }
}

/// A token that was read but not verified.
struct Parsed {
    algorithm: Option<JwtAlgorithm>,
    kid: Option<String>,
    claims: Claims,
    signed: Vec<u8>,
    signature: Vec<u8>,
}

fn object(part: &str) -> Result<Map<String, Value>, AuthError> {
    let bytes = URL_SAFE_NO_PAD.decode(part);
    let bytes = bytes.map_err(|_| AuthError::Malformed)?;
    serde_json::from_slice(&bytes).map_err(|_| AuthError::Malformed)
}

impl Parsed {
    fn read(token: &str) -> Result<Self, AuthError> {
        if token.len() > MAX_TOKEN {
            return Err(AuthError::Malformed);
        }
        let mut parts = token.split('.');
        let (Some(head), Some(body), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(AuthError::Malformed);
        };
        let header = object(head)?;
        if header.contains_key("crit") {
            return Err(AuthError::Malformed);
        }
        let kid = match header.get("kid") {
            None => None,
            Some(Value::String(kid)) => Some(kid.clone()),
            Some(_) => return Err(AuthError::Malformed),
        };
        let algorithm = header.get("alg").and_then(Value::as_str);
        Ok(Parsed {
            algorithm: algorithm.and_then(JwtAlgorithm::from_name),
            kid,
            claims: Claims(object(body)?),
            signed: token.as_bytes()[..head.len() + 1 + body.len()].to_vec(),
            signature: URL_SAFE_NO_PAD
                .decode(signature)
                .map_err(|_| AuthError::Malformed)?,
        })
    }
}

enum KeyData {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    P256(Vec<u8>),
    P384(Vec<u8>),
    Ed25519(Vec<u8>),
}

struct Key {
    kid: Option<String>,
    algorithm: Option<JwtAlgorithm>,
    data: KeyData,
}

impl Key {
    /// `None` for a key that is not for signatures or not supported.
    fn read(key: &Value) -> Option<Self> {
        let text = |name: &str| key.get(name).and_then(Value::as_str);
        let bytes = |name: &str| URL_SAFE_NO_PAD.decode(text(name)?).ok();
        let usable = |v: &Value| v == "sig";
        let verifies = |v: &Value| {
            v.as_array()
                .is_some_and(|a| a.iter().any(|o| o == "verify"))
        };
        if !key.get("use").is_none_or(usable) || !key.get("key_ops").is_none_or(verifies) {
            return None;
        }
        let point = |size: usize| {
            let (x, y) = (bytes("x")?, bytes("y")?);
            (x.len() == size && y.len() == size).then(|| [&[4][..], &x, &y].concat())
        };
        let data = match (text("kty")?, text("crv")) {
            ("RSA", _) => KeyData::Rsa {
                n: bytes("n")?,
                e: bytes("e")?,
            },
            ("EC", Some("P-256")) => KeyData::P256(point(32)?),
            ("EC", Some("P-384")) => KeyData::P384(point(48)?),
            ("OKP", Some("Ed25519")) => KeyData::Ed25519(bytes("x").filter(|x| x.len() == 32)?),
            _ => return None,
        };
        let algorithm = match text("alg") {
            Some(name) => Some(JwtAlgorithm::from_name(name)?),
            None => None,
        };
        Some(Key {
            kid: text("kid").map(str::to_owned),
            algorithm,
            data,
        })
    }

    fn fits(&self, algorithm: JwtAlgorithm) -> bool {
        use JwtAlgorithm::{ES256, ES384, EdDSA, PS256, PS384, PS512, RS256, RS384, RS512};
        self.algorithm.is_none_or(|a| a == algorithm)
            && match self.data {
                KeyData::Rsa { .. } => {
                    matches!(algorithm, RS256 | RS384 | RS512 | PS256 | PS384 | PS512)
                }
                KeyData::P256(_) => algorithm == ES256,
                KeyData::P384(_) => algorithm == ES384,
                KeyData::Ed25519(_) => algorithm == EdDSA,
            }
    }

    fn verify(&self, algorithm: JwtAlgorithm, signed: &[u8], given: &[u8]) -> bool {
        let checked = match &self.data {
            KeyData::Rsa { n, e } => {
                let parameters = match algorithm {
                    JwtAlgorithm::RS256 => &signature::RSA_PKCS1_2048_8192_SHA256,
                    JwtAlgorithm::RS384 => &signature::RSA_PKCS1_2048_8192_SHA384,
                    JwtAlgorithm::RS512 => &signature::RSA_PKCS1_2048_8192_SHA512,
                    JwtAlgorithm::PS256 => &signature::RSA_PSS_2048_8192_SHA256,
                    JwtAlgorithm::PS384 => &signature::RSA_PSS_2048_8192_SHA384,
                    JwtAlgorithm::PS512 => &signature::RSA_PSS_2048_8192_SHA512,
                    _ => return false,
                };
                RsaPublicKeyComponents { n, e }.verify(parameters, signed, given)
            }
            KeyData::P256(point) => {
                UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, point)
                    .verify(signed, given)
            }
            KeyData::P384(point) => {
                UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, point)
                    .verify(signed, given)
            }
            KeyData::Ed25519(x) => {
                UnparsedPublicKey::new(&signature::ED25519, x).verify(signed, given)
            }
        };
        self.fits(algorithm) && checked.is_ok()
    }
}

struct KeySet {
    keys: Vec<Key>,
    at: Instant,
}

impl KeySet {
    fn read(json: &[u8]) -> Result<Self, String> {
        let set: Value = serde_json::from_slice(json).map_err(|e| format!("key set: {e}"))?;
        let keys = set.get("keys").and_then(Value::as_array);
        let keys = keys.ok_or("key set without keys")?;
        if keys.len() > MAX_KEYS {
            return Err(format!("key set with more than {MAX_KEYS} keys"));
        }
        let keys: Vec<Key> = keys.iter().filter_map(Key::read).collect();
        if keys.is_empty() {
            return Err("key set without a usable key".into());
        }
        Ok(KeySet {
            keys,
            at: Instant::now(),
        })
    }

    /// The keys with the token's `kid`, or all when it has none.
    fn named<'a>(&'a self, kid: Option<&'a str>) -> impl Iterator<Item = &'a Key> {
        let keys = self.keys.iter();
        keys.filter(move |k| kid.is_none() || k.kid.as_deref() == kid)
    }
}

struct Remote {
    config: RemoteKeys,
    current: ArcSwapOption<KeySet>,
    /// The last request; held while one is made.
    asked: Arc<Mutex<Option<Instant>>>,
}

impl Remote {
    fn current(&self) -> Option<Arc<KeySet>> {
        let set = self.current.load_full();
        set.filter(|s| s.at.elapsed() < self.config.max_stale)
    }

    async fn keys(self: &Arc<Self>, kid: Option<&str>) -> Result<Arc<KeySet>, AuthError> {
        let known = |set: &Arc<KeySet>| set.named(kid).next().is_some();
        if let Some(set) = self.current().filter(known) {
            if set.at.elapsed() >= self.config.refresh
                && let Ok(guard) = Arc::clone(&self.asked).try_lock_owned()
            {
                self.fetch(guard);
            }
            return Ok(set);
        }
        let guard = Arc::clone(&self.asked).lock_owned().await;
        // Whoever held the lock may have brought the key.
        if let Some(set) = self.current().filter(known) {
            return Ok(set);
        }
        if let Some(request) = self.fetch(guard) {
            let _ = request.await;
        }
        self.current().ok_or(AuthError::Unavailable)
    }

    /// Fetches the set in a task of its own, so that a client that leaves does not stop it.
    fn fetch(
        self: &Arc<Self>,
        mut asked: tokio::sync::OwnedMutexGuard<Option<Instant>>,
    ) -> Option<tokio::task::JoinHandle<()>> {
        if asked.is_some_and(|at| at.elapsed() < self.config.min_interval) {
            return None;
        }
        *asked = Some(Instant::now());
        let me = Arc::clone(self);
        Some(tokio::spawn(async move {
            let request = FetchRequest::get(&me.config.url);
            let answer = me.config.fetch.fetch(request).await;
            if let Ok(answer) = answer
                && answer.status.is_success()
                && let Ok(set) = KeySet::read(&answer.body)
            {
                me.current.store(Some(Arc::new(set)));
            }
            drop(asked);
        }))
    }
}

enum Keys {
    Inline(Arc<KeySet>),
    Remote(Arc<Remote>),
}

/// Verifies the tokens of one issuer.
pub struct JwtVerifier {
    config: JwtIssuer,
    keys: Keys,
}

fn number(claims: &Claims, name: &str) -> Result<Option<f64>, AuthError> {
    match claims.0.get(name) {
        None => Ok(None),
        Some(v) => v.as_f64().map(Some).ok_or(AuthError::Malformed),
    }
}

pub(crate) fn unix_now() -> f64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap_or_default().as_secs_f64()
}

impl JwtVerifier {
    /// Checks the settings and reads inline keys.
    pub fn new(config: JwtIssuer) -> Result<Arc<Self>, String> {
        if config.issuer.is_empty() || config.audiences.is_empty() || config.algorithms.is_empty() {
            return Err("an issuer needs a name, an audience and an algorithm".into());
        }
        if config.clock_skew > MAX_SKEW {
            return Err("the clock skew is more than 5 minutes".into());
        }
        let keys = match &config.keys {
            JwtKeys::Inline(json) => Keys::Inline(Arc::new(KeySet::read(json.as_bytes())?)),
            JwtKeys::Remote(remote) => Keys::Remote(Arc::new(Remote {
                config: remote.clone(),
                current: ArcSwapOption::empty(),
                asked: Arc::default(),
            })),
        };
        Ok(Arc::new(JwtVerifier { config, keys }))
    }

    /// The claims of `token` when it is valid now.
    pub async fn verify(&self, token: &str) -> Result<Claims, AuthError> {
        self.check(Parsed::read(token)?).await
    }

    async fn check(&self, token: Parsed) -> Result<Claims, AuthError> {
        let config = &self.config;
        let algorithm = token
            .algorithm
            .filter(|a| config.algorithms.contains(a))
            .ok_or(AuthError::Algorithm)?;
        // What needs no signature comes first, so that old tokens cause no requests for keys.
        self.check_claims(&token.claims)?;
        let kid = token.kid.as_deref();
        let set = match &self.keys {
            Keys::Inline(set) => Arc::clone(set),
            Keys::Remote(remote) => remote.keys(kid).await?,
        };
        if set.named(kid).next().is_none() {
            return Err(AuthError::UnknownKey);
        }
        let mut fitting = set.named(kid).filter(|k| k.fits(algorithm)).peekable();
        if fitting.peek().is_none() {
            return Err(AuthError::Algorithm);
        }
        let valid = fitting
            .take(MAX_TRIES)
            .any(|k| k.verify(algorithm, &token.signed, &token.signature));
        valid.then_some(token.claims).ok_or(AuthError::Signature)
    }

    fn check_claims(&self, claims: &Claims) -> Result<(), AuthError> {
        if claims.0.get("iss").and_then(Value::as_str) != Some(self.config.issuer.as_str()) {
            return Err(AuthError::Issuer);
        }
        let wanted = |v: &Value| {
            let audiences = &self.config.audiences;
            v.as_str().is_some_and(|v| audiences.iter().any(|a| a == v))
        };
        let meant = match claims.0.get("aud") {
            Some(Value::Array(list)) => list.iter().any(wanted),
            Some(one) => wanted(one),
            None => false,
        };
        if !meant {
            return Err(AuthError::Audience);
        }
        let (now, skew) = (unix_now(), self.config.clock_skew.as_secs_f64());
        if number(claims, "exp")?.is_none_or(|exp| exp + skew <= now) {
            return Err(AuthError::Expired);
        }
        for name in ["nbf", "iat"] {
            if number(claims, name)?.is_some_and(|at| at > now + skew) {
                return Err(AuthError::NotYetValid);
            }
        }
        Ok(())
    }
}

/// The answer to a request without verified claims.
pub(crate) fn refusal(error: AuthError) -> DenyResponse {
    let status = match error {
        AuthError::Unavailable => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::UNAUTHORIZED,
    };
    let mut response = DenyResponse::new(status);
    if error != AuthError::Unavailable {
        // What exactly is wrong is for the inspection and its log.
        let challenge = HeaderValue::from_static(match error {
            AuthError::Missing => "Bearer",
            _ => "Bearer error=\"invalid_token\"",
        });
        response.headers.insert(header::WWW_AUTHENTICATE, challenge);
    }
    response
}

macro_rules! opaque_debug {
    ($($name:ident $text:expr;)*) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                let text: fn(&Self) -> &str = $text;
                f.debug_tuple(stringify!($name)).field(&text(self)).finish()
            }
        }
    )*};
}

opaque_debug! {
    JwtVerifier |v| &v.config.issuer;
    JwtIssuer |v| &v.issuer;
    RemoteKeys |v| &v.url;
    JwtRule |v| v.issuers.first().map_or("", |i| &i.config.issuer);
}

impl fmt::Debug for JwtKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            JwtKeys::Inline(_) => "Inline",
            JwtKeys::Remote(_) => "Remote",
        })
    }
}
