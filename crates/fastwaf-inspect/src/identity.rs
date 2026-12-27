//! Rate-limit keys from who sent the request.
//!
//! A JWT claim counts only when the token of the caller was verified ([`crate::token`]).
//! Everything else (no token, a token that does not verify, a claim that is missing) gives no
//! key, and the limit counts the request under its own key, so a made-up token never opens a
//! new bucket. An API key cannot be
//! verified here: a limit per API key belongs next to a limit per client address.
//!
//! Only SHA-256 digests of identities leave this module.

use std::borrow::Cow;
use std::collections::BTreeMap;

use fastwaf_core::diag::codes;
use fastwaf_core::{
    Caller, CompileError, CompiledLimitKeyer, Diagnostic, Feature, HeadFacts, IdentityKind,
    LimitKey, LimitKeyer, PluginContext,
};
use fastwaf_ir::plugins::{ApiKeyIr, IdentityKeyIr, RateLimitIdentityIr, ids};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::token::{credential, single};

/// Longest API key looked at.
const MAX_API_KEY: usize = 4096;

/// The `rate-limit-identity` plugin.
pub struct RateLimitIdentity;

enum Source {
    Claim(String),
    ApiKey(ApiKeyIr),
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
                IdentityKeyIr::JwtClaim(_) if cx.object(ids::CALLER).is_none() => {
                    return Err(invalid(format!("rate limit {limit}: needs callerIdentity")));
                }
                IdentityKeyIr::JwtClaim(claim) => Source::Claim(claim),
            };
            out.insert(limit, source);
        }
        Ok(Box::new(Keyer(out)))
    }
}

/// The value of `claim` in a verified token, with its issuer.
fn verified(caller: &Caller, claim: &str) -> Option<String> {
    let value = match caller.claim(claim)? {
        Value::String(s) if !s.is_empty() => s.clone(),
        Value::Number(n) if n.is_i64() || n.is_u64() => n.to_string(),
        _ => return None,
    };
    let iss = caller.claim("iss").and_then(Value::as_str)?;
    Some(format!("{iss}\0{claim}\0{value}"))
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
            Source::Claim(claim) => {
                let id = verified(head.tx.caller?, claim)?;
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
