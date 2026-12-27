//! Rate-limit keys from who sent the request.
//!
//! A JWT claim counts only when the token's signature verifies against the policy's keys and
//! the token is valid now, for an accepted issuer and audience. Everything else (no token, a
//! token that does not verify, a claim that is missing) gives no key, and the limit counts the
//! request under its own key, so a made-up token never opens a new bucket. An API key cannot be
//! verified here: a limit per API key belongs next to a limit per client address.
//!
//! Only SHA-256 digests of identities leave this module.

use std::borrow::Cow;
use std::collections::BTreeMap;

use fastwaf_core::diag::codes;
use fastwaf_core::{
    CompileError, CompiledLimitKeyer, Diagnostic, Feature, HeadFacts, IdentityKind, LimitKey,
    LimitKeyer, PluginContext,
};
use fastwaf_ir::plugins::{ApiKeyIr, IdentityKeyIr, RateLimitIdentityIr, TokenIr, ids};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::token::{Verifier, credential, now, single};

/// Longest API key looked at.
const MAX_API_KEY: usize = 4096;

/// The `rate-limit-identity` plugin.
pub struct RateLimitIdentity;

enum Source {
    Jwt(JwtSource),
    ApiKey(ApiKeyIr),
}

struct JwtSource {
    claim: String,
    verifier: Verifier,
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
                IdentityKeyIr::JwtClaim(ir) => Source::Jwt(JwtSource {
                    claim: ir.claim,
                    verifier: Verifier::new(TokenIr {
                        header: ir.header,
                        issuers: ir.issuers,
                        audiences: ir.audiences,
                        keys: ir.keys,
                    })
                    .map_err(|m| invalid(format!("rate limit {limit}: {m}")))?,
                }),
            };
            out.insert(limit, source);
        }
        Ok(Box::new(Keyer(out)))
    }
}

impl JwtSource {
    /// The verified claim value as text.
    fn claim(&self, token: &[u8], now: u64) -> Option<String> {
        let claims = self.verifier.claims(token, now)?;
        let value = match claims.get(&self.claim)? {
            Value::String(s) if !s.is_empty() => s.clone(),
            Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
            _ => return None,
        };
        let iss = claims.get("iss").and_then(Value::as_str);
        Some(format!("{}\0{}\0{value}", iss.unwrap_or(""), self.claim))
    }
}

fn digest(label: &str, value: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(label.as_bytes());
    h.update([0]);
    h.update(value);
    h.finalize().into()
}

impl CompiledLimitKeyer for Keyer {
    fn key(&self, limit: &str, head: &HeadFacts<'_>) -> Option<LimitKey> {
        match self.0.get(limit)? {
            Source::Jwt(jwt) => {
                let token = jwt.verifier.token(head.tx.headers).ok()??;
                let id = jwt.claim(token, now())?;
                Some(LimitKey::identity(
                    IdentityKind::JwtClaim,
                    &digest("jwt", id.as_bytes()),
                ))
            }
            Source::ApiKey(source) => {
                let value = match source {
                    ApiKeyIr::Header(name) => credential(name, single(head.tx.headers, name)?),
                    ApiKeyIr::Query(name) => {
                        let mut all = head.query.iter().filter(|(n, _)| *n == name.as_bytes());
                        let (_, v) = all.next()?;
                        if all.next().is_some() {
                            return None;
                        }
                        Cow::Borrowed(*v)
                    }
                };
                (!value.is_empty() && value.len() <= MAX_API_KEY)
                    .then(|| LimitKey::identity(IdentityKind::ApiKey, &digest("apikey", &value)))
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
