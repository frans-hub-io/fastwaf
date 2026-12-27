//! Tokens of callers: a JSON Web Token counts only when its signature verifies against the
//! policy's keys and it is valid now, for an accepted issuer and audience.

use std::borrow::Cow;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{self, RsaPublicKeyComponents, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use fastwaf_core::diag::codes;
use fastwaf_core::{
    Caller, CallerVerifier, CompileError, CompiledCallerVerifier, Diagnostic, Feature, HeaderList,
    PluginContext,
};
use fastwaf_ir::plugins::{TokenIr, ids};
use serde_json::{Map, Value};

/// Longest token looked at.
const MAX_TOKEN: usize = 16 * 1024;
/// Keys per issuer.
const MAX_KEYS: usize = 32;
/// Signatures tried per token.
const MAX_TRIES: usize = 4;
/// Clock difference allowed.
const LEEWAY: u64 = 60;

/// Verifies tokens.
pub(crate) struct Verifier {
    header: String,
    issuers: Vec<Issuer>,
}

struct Issuer {
    name: String,
    audiences: Vec<String>,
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

/// Seconds since the epoch.
pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

/// The only value of a header; `None` when it is absent or sent twice.
pub(crate) fn single<'a>(headers: &'a HeaderList, name: &'a str) -> Option<&'a [u8]> {
    let mut all = headers.get_all(name.as_bytes());
    let first = all.next()?;
    all.next().is_none().then_some(first)
}

/// A credential without what does not change its meaning: spaces around it, and for
/// `Authorization` the letter case of the scheme and the number of spaces after it.
pub(crate) fn credential<'a>(name: &str, value: &'a [u8]) -> Cow<'a, [u8]> {
    let value = value.trim_ascii();
    if !name.ends_with("authorization") {
        return Cow::Borrowed(value);
    }
    let Some(end) = value.iter().position(u8::is_ascii_whitespace) else {
        return Cow::Borrowed(value);
    };
    let mut out = value[..end].to_ascii_lowercase();
    out.push(b' ');
    out.extend_from_slice(value[end..].trim_ascii());
    Cow::Owned(out)
}

/// The header was sent more than once.
pub(crate) struct Repeated;

impl Verifier {
    pub(crate) fn new(mut ir: TokenIr) -> Result<Self, String> {
        if ir.issuers.is_empty() {
            return Err("a token needs an issuer".into());
        }
        ir.header.make_ascii_lowercase();
        let mut issuers: Vec<Issuer> = Vec::with_capacity(ir.issuers.len());
        for i in ir.issuers {
            let bad = |m: &str| format!("issuer {}: {m}", i.issuer);
            if i.issuer.is_empty() || issuers.iter().any(|o| o.name == i.issuer) {
                return Err(bad("empty or there twice"));
            }
            if i.audiences.is_empty() || i.audiences.iter().any(String::is_empty) {
                return Err(bad("needs audiences"));
            }
            if i.keys.is_empty() || i.keys.len() > MAX_KEYS {
                return Err(bad(&format!("needs 1 to {MAX_KEYS} public keys")));
            }
            let keys = i
                .keys
                .iter()
                .map(|k| {
                    VerifyKey::parse(k)
                        .ok_or_else(|| bad("not a public RSA, P-256, P-384 or Ed25519 key"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            issuers.push(Issuer {
                name: i.issuer,
                audiences: i.audiences,
                keys,
            });
        }
        Ok(Verifier {
            header: ir.header,
            issuers,
        })
    }

    /// The token in the header.
    pub(crate) fn token<'a>(
        &'a self,
        headers: &'a HeaderList,
    ) -> Result<Option<&'a [u8]>, Repeated> {
        if headers.first(self.header.as_bytes()).is_none() {
            return Ok(None);
        }
        let raw = single(headers, &self.header).ok_or(Repeated)?.trim_ascii();
        Ok(Some(match raw.get(..7) {
            Some(p) if p.eq_ignore_ascii_case(b"bearer ") => raw[7..].trim_ascii(),
            _ => raw,
        }))
    }

    /// The claims of a token that is valid at `now`.
    pub(crate) fn claims(&self, token: &[u8], now: u64) -> Option<Map<String, Value>> {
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
        // Not trusted yet: it only chooses the keys that must have signed it.
        let claims: Map<String, Value> =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload).ok()?).ok()?;
        let iss = claims.get("iss")?.as_str()?;
        let issuer = self.issuers.iter().find(|i| i.name == iss)?;
        issuer
            .keys
            .iter()
            .filter(|k| match (kid, k.kid.as_deref()) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            })
            .take(MAX_TRIES)
            .find(|k| k.verify(alg, message.as_bytes(), &sig))?;
        let time = |k: &str| claims.get(k).and_then(Value::as_f64);
        #[allow(clippy::cast_precision_loss)]
        let (now, leeway) = (now as f64, LEEWAY as f64);
        if time("exp")? + leeway < now || time("nbf").is_some_and(|t| t > now + leeway) {
            return None;
        }
        let accepted = |v: &Value| {
            v.as_str()
                .is_some_and(|a| issuer.audiences.iter().any(|x| x == a))
        };
        let ok = match claims.get("aud")? {
            Value::Array(all) => all.iter().any(accepted),
            one => accepted(one),
        };
        if !ok {
            return None;
        }
        Some(claims)
    }
}

/// The `caller` plugin.
pub struct TokenCaller;

impl CallerVerifier for TokenCaller {
    fn id(&self) -> &'static str {
        ids::CALLER
    }

    fn feature(&self) -> Option<Feature> {
        None
    }

    fn compile(
        &self,
        cx: &PluginContext<'_>,
    ) -> Result<Box<dyn CompiledCallerVerifier>, CompileError> {
        serde_json::from_value(cx.config().clone())
            .map_err(|e| e.to_string())
            .and_then(Verifier::new)
            .map(|v| Box::new(v) as Box<dyn CompiledCallerVerifier>)
            .map_err(|m| {
                CompileError::from_diagnostic(Diagnostic::error(
                    codes::POLICY_INVALID,
                    format!("callerIdentity: {m}"),
                ))
            })
    }
}

impl CompiledCallerVerifier for Verifier {
    fn verify(&self, headers: &HeaderList) -> Caller {
        match self.token(headers) {
            Ok(None) => Caller::Missing,
            Ok(Some(t)) => self
                .claims(t, now())
                .map_or(Caller::Invalid, Caller::Verified),
            Err(Repeated) => Caller::Invalid,
        }
    }
}

/// Registers the plugin.
pub fn register(registry: &mut fastwaf_core::PluginRegistry) {
    registry.callers.push(std::sync::Arc::new(TokenCaller));
}
