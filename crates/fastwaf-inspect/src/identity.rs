//! Rate-limit keys from who sent the request.
//!
//! A JWT claim counts only when the token's signature verifies against the policy's keys and
//! the token is valid now, for an accepted issuer and audience. Everything else (no token, a
//! token that does not verify, a claim that is missing) gives no key, and the limit counts the
//! request under its own key, so a made-up token never opens a new bucket. An API key cannot be
//! verified here: a limit per API key belongs next to a limit per client address.
//!
//! Only SHA-256 digests of identities leave this module.

use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fastwaf_core::diag::codes;
use fastwaf_core::{
    CompileError, CompiledLimitKeyer, Diagnostic, Feature, HeadFacts, IdentityKind, LimitKey,
    LimitKeyer, PluginContext,
};
use fastwaf_ir::plugins::{ApiKeyIr, IdentityKeyIr, JwtClaimIr, RateLimitIdentityIr, ids};
use serde_json::Value;
use sha2::{Digest, Sha256};

/// Longest token looked at.
const MAX_TOKEN: usize = 16 * 1024;
/// Longest API key looked at.
const MAX_API_KEY: usize = 4096;
/// Keys per claim source.
const MAX_KEYS: usize = 32;
/// Signatures tried per token.
const MAX_TRIES: usize = 4;
/// Clock difference allowed.
const LEEWAY: u64 = 60;

/// The `rate-limit-identity` plugin.
pub struct RateLimitIdentity;

enum Source {
    Jwt(JwtSource),
    ApiKey(ApiKeyIr),
}

struct JwtSource {
    ir: JwtClaimIr,
    keys: Vec<VerifyKey>,
}

struct VerifyKey {
    kid: Option<String>,
    alg: Option<String>,
    material: Material,
}

enum Material {
    Rsa { n: Vec<u8>, e: Vec<u8> },
    P256(Vec<u8>),
    P384(Vec<u8>),
    Ed25519(Vec<u8>),
}

struct Keyer(BTreeMap<String, Source>);

fn invalid(message: impl Into<String>) -> CompileError {
    CompileError::from_diagnostic(Diagnostic::error(codes::POLICY_INVALID, message))
}

impl LimitKeyer for RateLimitIdentity {
    fn id(&self) -> &'static str {
        ids::RATE_LIMIT_IDENTITY
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(&self, cx: &PluginContext<'_>) -> Result<Box<dyn CompiledLimitKeyer>, CompileError> {
        let ir: RateLimitIdentityIr =
            serde_json::from_value(cx.config().clone()).map_err(|e| invalid(e.to_string()))?;
        let mut out = BTreeMap::new();
        for (limit, key) in ir.limits {
            let source = match key {
                IdentityKeyIr::ApiKey(k) => Source::ApiKey(match k {
                    ApiKeyIr::Header(h) => ApiKeyIr::Header(h.to_ascii_lowercase()),
                    q => q,
                }),
                IdentityKeyIr::JwtClaim(mut ir) => {
                    if ir.keys.is_empty() || ir.keys.len() > MAX_KEYS {
                        return Err(invalid(format!(
                            "rate limit {limit}: a claim key needs 1 to {MAX_KEYS} public keys"
                        )));
                    }
                    ir.header.make_ascii_lowercase();
                    let keys = ir
                        .keys
                        .iter()
                        .map(|k| {
                            VerifyKey::parse(k).ok_or_else(|| {
                                invalid(format!(
                                    "rate limit {limit}: not a public RSA, P-256, P-384 or Ed25519 key"
                                ))
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    Source::Jwt(JwtSource { ir, keys })
                }
            };
            out.insert(limit, source);
        }
        Ok(Box::new(Keyer(out)))
    }
}

fn decode(v: &Value) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(v.as_str()?).ok()
}

impl VerifyKey {
    fn parse(jwk: &Value) -> Option<Self> {
        let text = |k: &str| jwk.get(k).and_then(Value::as_str);
        if text("use").is_some_and(|u| u != "sig") || jwk.get("d").is_some() {
            return None;
        }
        let point = |n: usize| {
            let (x, y) = (decode(jwk.get("x")?)?, decode(jwk.get("y")?)?);
            (x.len() == n && y.len() == n).then(|| [vec![4], x, y].concat())
        };
        let material = match (text("kty")?, text("crv")) {
            ("RSA", _) => {
                let n = decode(jwk.get("n")?)?;
                if n.len() < 256 {
                    return None;
                }
                Material::Rsa {
                    n,
                    e: decode(jwk.get("e")?)?,
                }
            }
            ("EC", Some("P-256")) => Material::P256(point(32)?),
            ("EC", Some("P-384")) => Material::P384(point(48)?),
            ("OKP", Some("Ed25519")) => {
                Material::Ed25519(decode(jwk.get("x")?).filter(|x| x.len() == 32)?)
            }
            _ => return None,
        };
        Some(VerifyKey {
            kid: text("kid").map(str::to_owned),
            alg: text("alg").map(str::to_owned),
            material,
        })
    }

    /// Whether the signature verifies. The algorithm must belong to the key's type, so a token
    /// cannot choose how it is checked.
    fn verify(&self, alg: &str, message: &[u8], sig: &[u8]) -> bool {
        if self.alg.as_deref().is_some_and(|a| a != alg) {
            return false;
        }
        match &self.material {
            Material::Rsa { n, e } => {
                let params = match alg {
                    "RS256" => &signature::RSA_PKCS1_2048_8192_SHA256,
                    "RS384" => &signature::RSA_PKCS1_2048_8192_SHA384,
                    "RS512" => &signature::RSA_PKCS1_2048_8192_SHA512,
                    "PS256" => &signature::RSA_PSS_2048_8192_SHA256,
                    "PS384" => &signature::RSA_PSS_2048_8192_SHA384,
                    "PS512" => &signature::RSA_PSS_2048_8192_SHA512,
                    _ => return false,
                };
                RsaPublicKeyComponents { n, e }
                    .verify(params, message, sig)
                    .is_ok()
            }
            Material::P256(k) if alg == "ES256" => {
                UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_FIXED, k)
                    .verify(message, sig)
                    .is_ok()
            }
            Material::P384(k) if alg == "ES384" => {
                UnparsedPublicKey::new(&signature::ECDSA_P384_SHA384_FIXED, k)
                    .verify(message, sig)
                    .is_ok()
            }
            Material::Ed25519(k) if alg == "EdDSA" => {
                UnparsedPublicKey::new(&signature::ED25519, k)
                    .verify(message, sig)
                    .is_ok()
            }
            _ => false,
        }
    }
}

impl JwtSource {
    /// The verified claim value as text.
    fn claim(&self, token: &[u8], now: u64) -> Option<String> {
        if token.len() > MAX_TOKEN {
            return None;
        }
        let token = std::str::from_utf8(token).ok()?;
        let (message, sig) = token.rsplit_once('.')?;
        let (head, payload) = message.split_once('.')?;
        if payload.contains('.') {
            return None;
        }
        let head: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(head).ok()?).ok()?;
        if head.get("crit").is_some() {
            return None;
        }
        let alg = head.get("alg")?.as_str()?;
        let kid = head.get("kid").and_then(Value::as_str);
        let sig = URL_SAFE_NO_PAD.decode(sig).ok()?;
        self.keys
            .iter()
            .filter(|k| match (kid, k.kid.as_deref()) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            })
            .take(MAX_TRIES)
            .find(|k| k.verify(alg, message.as_bytes(), &sig))?;
        let claims: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
        let time = |k: &str| claims.get(k).and_then(Value::as_f64);
        #[allow(clippy::cast_precision_loss)]
        let (now, leeway) = (now as f64, LEEWAY as f64);
        if time("exp")? + leeway < now || time("nbf").is_some_and(|t| t > now + leeway) {
            return None;
        }
        let iss = claims.get("iss").and_then(Value::as_str);
        if !self.ir.issuers.is_empty()
            && !iss.is_some_and(|i| self.ir.issuers.iter().any(|x| x == i))
        {
            return None;
        }
        if !self.ir.audiences.is_empty() {
            let wanted = |v: &Value| {
                v.as_str()
                    .is_some_and(|a| self.ir.audiences.iter().any(|x| x == a))
            };
            let ok = match claims.get("aud")? {
                Value::Array(all) => all.iter().any(wanted),
                one => wanted(one),
            };
            if !ok {
                return None;
            }
        }
        let value = match claims.get(&self.ir.claim)? {
            Value::String(s) if !s.is_empty() => s.clone(),
            Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
            _ => return None,
        };
        Some(format!("{}\0{}\0{value}", iss.unwrap_or(""), self.ir.claim))
    }
}

fn digest(label: &str, value: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(label.as_bytes());
    h.update([0]);
    h.update(value);
    h.finalize().into()
}

/// The only value of a header; `None` when it is absent or sent twice.
fn single<'a>(head: &HeadFacts<'a>, name: &'a str) -> Option<&'a [u8]> {
    let mut all = head.tx.headers.get_all(name.as_bytes());
    let first = all.next()?;
    all.next().is_none().then_some(first)
}

impl CompiledLimitKeyer for Keyer {
    fn key(&self, limit: &str, head: &HeadFacts<'_>) -> Option<LimitKey> {
        match self.0.get(limit)? {
            Source::Jwt(jwt) => {
                let raw = single(head, &jwt.ir.header)?.trim_ascii();
                let token = match raw.get(..7) {
                    Some(p) if p.eq_ignore_ascii_case(b"bearer ") => raw[7..].trim_ascii(),
                    _ => raw,
                };
                let now = SystemTime::now().duration_since(UNIX_EPOCH).ok()?.as_secs();
                let id = jwt.claim(token, now)?;
                Some(LimitKey::identity(
                    IdentityKind::JwtClaim,
                    &digest("jwt", id.as_bytes()),
                ))
            }
            Source::ApiKey(source) => {
                let value = match source {
                    ApiKeyIr::Header(name) => single(head, name)?.trim_ascii(),
                    ApiKeyIr::Query(name) => {
                        let mut all = head.query.iter().filter(|(n, _)| *n == name.as_bytes());
                        let (_, v) = all.next()?;
                        if all.next().is_some() {
                            return None;
                        }
                        v
                    }
                };
                (!value.is_empty() && value.len() <= MAX_API_KEY)
                    .then(|| LimitKey::identity(IdentityKind::ApiKey, &digest("apikey", value)))
            }
        }
    }
}

/// Registers the plugin.
pub fn register(registry: &mut fastwaf_core::PluginRegistry) {
    registry
        .limit_keyers
        .push(std::sync::Arc::new(RateLimitIdentity));
}
