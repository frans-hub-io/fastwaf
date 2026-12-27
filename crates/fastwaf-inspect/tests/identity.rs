//! Identity keys of rate limits through the engine.

use std::collections::BTreeMap;
use std::sync::Arc;

use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use fastwaf_core::{Action, HardContext, PluginRegistry, RateLimitIr, RateLimitKey, Reason, Step};
use fastwaf_engine::{CompiledPolicy, Transaction};
use fastwaf_ir::plugins::{
    ApiKeyIr, IdentityKeyIr, RateLimitIdentityIr, TokenIr, TokenIssuerIr, ids,
};
use fastwaf_testkit::{begin, object, policy, settle};
use serde_json::json;

fn limit(requests: u32) -> RateLimitIr {
    RateLimitIr {
        name: "api".into(),
        key: RateLimitKey::ClientIp,
        requests,
        period_ms: 60_000,
        burst: requests,
    }
}

async fn ask(p: &Arc<CompiledPolicy>, path: &str, head: &[(&str, &str)]) -> (Transaction, Reason) {
    let (mut tx, step) = begin(p, "GET", path, head, true);
    let Step::Done(v) = settle(&mut tx, step).await else {
        panic!("undecided");
    };
    if v.reason == Reason::RateLimited {
        assert_eq!((v.action, v.status), (Action::Block, 429));
    }
    (tx, v.reason)
}

fn token(key: &Ed25519KeyPair, claims: &serde_json::Value) -> String {
    let head = B64.encode(br#"{"alg":"EdDSA","kid":"k1"}"#);
    let message = format!("{head}.{}", B64.encode(claims.to_string()));
    let sig = B64.encode(key.sign(message.as_bytes()));
    format!("Bearer {message}.{sig}")
}

fn keyed(source: IdentityKeyIr, caller: Option<&TokenIr>) -> Arc<CompiledPolicy> {
    let mut r = PluginRegistry::new();
    fastwaf_inspect::identity::register(&mut r);
    fastwaf_inspect::token::register(&mut r);
    let ir = RateLimitIdentityIr {
        limits: BTreeMap::from([("api".to_owned(), source)]),
    };
    let mut objects = vec![object(ids::RATE_LIMIT_IDENTITY, &ir)];
    objects.extend(caller.map(|c| object(ids::CALLER, c)));
    policy(&r, objects, |p| {
        p.rate_limits = vec![limit(1)];
    })
}

#[tokio::test]
async fn only_a_verified_claim_is_a_key() {
    let key = Ed25519KeyPair::from_seed_unchecked(&[7; 32]).expect("key");
    let other = Ed25519KeyPair::from_seed_unchecked(&[8; 32]).expect("key");
    let partner = Ed25519KeyPair::from_seed_unchecked(&[9; 32]).expect("key");
    let issuer = |name: &str, key: &Ed25519KeyPair| TokenIssuerIr {
        issuer: name.into(),
        audiences: vec!["shop".into()],
        keys: vec![json!({
            "kty": "OKP", "crv": "Ed25519", "kid": "k1",
            "x": B64.encode(key.public_key().as_ref()),
        })],
    };
    let caller = TokenIr {
        header: "Authorization".into(),
        issuers: vec![
            issuer("https://id.example.com", &key),
            issuer("https://partner.example.com", &partner),
        ],
    };
    let p = keyed(IdentityKeyIr::JwtClaim("sub".into()), Some(&caller));
    let claims = |sub: &str, exp: u64| json!({"iss": "https://id.example.com", "aud": "shop", "sub": sub, "exp": exp});
    let far = 4_000_000_000;
    let ask = async |t: &str| ask(&p, "/", &[("authorization", t)]).await;
    let alice = token(&key, &claims("alice", far));
    assert_eq!(ask(&alice).await.1, Reason::Allowed);
    let (tx, got) = ask(&alice).await;
    assert_eq!(got, Reason::RateLimited);
    let Some(HardContext::RateLimit(c)) = tx.hard_context() else {
        panic!("context");
    };
    assert_eq!(c.key_value.as_deref(), Some("jwtClaim"));
    assert_eq!(
        ask(&token(&key, &claims("bob", far))).await.1,
        Reason::Allowed
    );

    let forged = token(&other, &claims("carol", far));
    assert_eq!(ask(&forged).await.1, Reason::Allowed);
    for t in [
        token(&other, &claims("dave", far)),
        token(&key, &claims("erin", 1)),
        token(
            &key,
            &json!({"iss": "https://evil.example.com", "aud": "shop", "sub": "x", "exp": far}),
        ),
        token(
            &key,
            &json!({"iss": "https://id.example.com", "aud": "crm", "sub": "x", "exp": far}),
        ),
        token(
            &key,
            &json!({"iss": "https://id.example.com", "sub": "x", "exp": far}),
        ),
        // The keys of one issuer say nothing about the users of another.
        token(&partner, &claims("alice", far)),
        token(
            &key,
            &json!({"iss": "https://id.example.com", "aud": "shop", "sub": "x"}),
        ),
    ] {
        assert_eq!(
            ask(&t).await.1,
            Reason::RateLimited,
            "counted under the address"
        );
    }
}

#[tokio::test]
async fn api_keys_count_apart() {
    let p = keyed(
        IdentityKeyIr::ApiKey(ApiKeyIr::Header("X-Api-Key".into())),
        None,
    );
    for (key, want) in [
        ("one", Reason::Allowed),
        ("two", Reason::Allowed),
        ("one", Reason::RateLimited),
    ] {
        assert_eq!(ask(&p, "/", &[("x-api-key", key)]).await.1, want);
    }
    let p = keyed(IdentityKeyIr::ApiKey(ApiKeyIr::Query("key".into())), None);
    assert_eq!(ask(&p, "/?key=a", &[]).await.1, Reason::Allowed);
    assert_eq!(ask(&p, "/?key=a", &[]).await.1, Reason::RateLimited);
}
