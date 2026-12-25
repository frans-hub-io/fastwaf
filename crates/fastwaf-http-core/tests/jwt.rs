//! Verification of tokens over loopback.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{
    self, ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RsaKeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use bytes::Bytes;
use common::*;
use fastwaf_http_core::{
    AuthError, Authentication, BodyDecision, BodyMode, ClaimHeader, Fetch, FetchError, FetchFuture,
    FetchRequest, FetchResponse, Filter, HeadDecision, HeaderChanges, HookFuture, HttpsFetcher,
    Inspection, Inspector, JwtAlgorithm, JwtIssuer, JwtKeys, JwtRule, JwtVerifier, Listener,
    ListenerOptions, Proxy, RemoteKeys, RequestEnd, RequestHead, TcpConnector, TokenSource,
    UpstreamOptions,
};
use http::{HeaderMap, HeaderName, StatusCode};
use serde_json::{Value, json};

const ISSUER: &str = "https://id.example.com";

struct Signer {
    kid: &'static str,
    key: SignKey,
}

enum SignKey {
    Es256(EcdsaKeyPair),
    Ed25519(Ed25519KeyPair),
    Rsa(RsaKeyPair),
}

fn b64(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

impl Signer {
    fn es256(kid: &'static str) -> Self {
        let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
        Signer {
            kid,
            key: SignKey::Es256(key),
        }
    }

    fn jwk(&self) -> Value {
        let mut out = match &self.key {
            SignKey::Es256(k) => {
                let point = k.public_key().as_ref();
                json!({"kty": "EC", "crv": "P-256", "x": b64(&point[1..33]), "y": b64(&point[33..])})
            }
            SignKey::Ed25519(k) => {
                json!({"kty": "OKP", "crv": "Ed25519", "x": b64(k.public_key())})
            }
            SignKey::Rsa(k) => {
                // PKCS #1: a sequence of the modulus, 256 bytes and a zero, and the exponent.
                let der = k.public_key().as_ref();
                let (n, e) = (&der[9..265], &der[267..270]);
                json!({"kty": "RSA", "use": "sig", "n": b64(n), "e": b64(e)})
            }
        };
        out["kid"] = self.kid.into();
        out
    }

    fn sign(&self, alg: &str, claims: &Value) -> String {
        self.sign_with(&json!({"alg": alg, "kid": self.kid}), claims)
    }

    fn sign_with(&self, header: &Value, claims: &Value) -> String {
        let text = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
        let random = SystemRandom::new();
        let signature = match &self.key {
            SignKey::Es256(k) => k.sign(&random, text.as_bytes()).unwrap().as_ref().to_vec(),
            SignKey::Ed25519(k) => k.sign(text.as_bytes()).as_ref().to_vec(),
            SignKey::Rsa(k) => {
                let mut out = vec![0; k.public_modulus_len()];
                let padding: &dyn signature::RsaEncoding = if header["alg"] == "PS256" {
                    &signature::RSA_PSS_SHA256
                } else {
                    &signature::RSA_PKCS1_SHA256
                };
                k.sign(padding, &random, text.as_bytes(), &mut out).unwrap();
                out
            }
        };
        format!("{text}.{}", b64(signature))
    }
}

fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap().as_secs()
}

fn claims() -> Value {
    json!({"iss": ISSUER, "aud": ["other", "api"], "sub": "alice", "exp": now() + 60, "iat": now()})
}

fn with(name: &str, value: Value) -> Value {
    let mut out = claims();
    out[name] = value;
    out
}

fn set(signers: &[&Signer]) -> String {
    let keys: Vec<Value> = signers.iter().map(|s| s.jwk()).collect();
    json!({ "keys": keys }).to_string()
}

fn issuer(keys: JwtKeys) -> JwtIssuer {
    JwtIssuer {
        issuer: ISSUER.into(),
        audiences: vec!["api".into()],
        algorithms: vec![
            JwtAlgorithm::ES256,
            JwtAlgorithm::EdDSA,
            JwtAlgorithm::PS256,
        ],
        keys,
        clock_skew: Duration::from_secs(5),
    }
}

#[tokio::test]
async fn only_what_the_issuer_signed_for_this_audience_passes() {
    let ec = Signer::es256("ec");
    let ed = Signer {
        kid: "ed",
        key: SignKey::Ed25519(Ed25519KeyPair::generate().unwrap()),
    };
    let rsa = RsaKeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
    let rsa = Signer {
        kid: "rsa",
        key: SignKey::Rsa(rsa),
    };
    let keys = JwtKeys::Inline(set(&[&ec, &ed, &rsa]));
    let v = JwtVerifier::new(issuer(keys)).unwrap();
    for (signer, alg) in [(&ec, "ES256"), (&ed, "EdDSA"), (&rsa, "PS256")] {
        let good = v.verify(&signer.sign(alg, &claims())).await.unwrap();
        assert_eq!(good.subject(), Some("alice"));
        let no_kid = signer.sign_with(&json!({ "alg": alg }), &claims());
        assert!(v.verify(&no_kid).await.is_ok());
    }
    let fake = Signer::es256("ec");
    let good = ec.sign("ES256", &claims());
    let (text, signature) = good.rsplit_once('.').unwrap();
    let none = format!(
        "{}.{}.",
        b64(r#"{"alg":"none"}"#),
        b64(claims().to_string())
    );
    let other_kid = json!({"alg": "ES256", "kid": "x"});
    let critical = json!({"alg": "ES256", "kid": "ec", "crit": ["exp"]});
    for (token, want) in [
        (none, AuthError::Algorithm),
        (rsa.sign("RS256", &claims()), AuthError::Algorithm),
        (rsa.sign("HS256", &claims()), AuthError::Algorithm),
        (ec.sign("PS256", &claims()), AuthError::Algorithm),
        (fake.sign("ES256", &claims()), AuthError::Signature),
        (ec.sign_with(&other_kid, &claims()), AuthError::UnknownKey),
        (ec.sign_with(&critical, &claims()), AuthError::Malformed),
        (
            ec.sign("ES256", &with("iss", json!("x"))),
            AuthError::Issuer,
        ),
        (
            ec.sign("ES256", &with("aud", json!("x"))),
            AuthError::Audience,
        ),
        (
            ec.sign("ES256", &with("aud", json!([]))),
            AuthError::Audience,
        ),
        (
            ec.sign("ES256", &with("exp", json!(now() - 10))),
            AuthError::Expired,
        ),
        (
            ec.sign("ES256", &with("exp", json!("9"))),
            AuthError::Malformed,
        ),
        (
            ec.sign("ES256", &with("exp", Value::Null)),
            AuthError::Malformed,
        ),
        (
            ec.sign("ES256", &with("nbf", json!(now() + 60))),
            AuthError::NotYetValid,
        ),
        (format!("{text}.{signature}."), AuthError::Malformed),
        (format!("{text}.{signature}="), AuthError::Malformed),
        (format!("{text}x.{signature}"), AuthError::Malformed),
        (String::new(), AuthError::Malformed),
    ] {
        assert_eq!(v.verify(&token).await, Err(want), "{token}");
    }
    let late = ec.sign("ES256", &with("exp", json!(now() - 2)));
    assert!(v.verify(&late).await.is_ok(), "within the clock skew");

    let keys = || JwtKeys::Inline(set(&[&ec]));
    for bad in [
        JwtIssuer {
            audiences: vec![],
            ..issuer(keys())
        },
        JwtIssuer {
            algorithms: vec![],
            ..issuer(keys())
        },
        JwtIssuer {
            clock_skew: Duration::from_secs(301),
            ..issuer(keys())
        },
        issuer(JwtKeys::Inline(
            r#"{"keys":[{"kty":"oct","k":"AA"}]}"#.into(),
        )),
    ] {
        assert!(JwtVerifier::new(bad).is_err());
    }
}

#[derive(Default)]
struct Scripted {
    answer: Mutex<Option<String>>,
    calls: AtomicUsize,
}

impl Fetch for Scripted {
    fn fetch(&self, _: FetchRequest) -> FetchFuture {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let answer = self.answer.lock().unwrap().clone();
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let body = answer.ok_or_else(|| FetchError("scripted".into()))?;
            Ok(FetchResponse {
                status: StatusCode::OK,
                body: Bytes::from(body),
            })
        })
    }
}

#[tokio::test(start_paused = true)]
async fn remote_keys_are_kept_and_requests_for_them_are_bounded() {
    let (old, new) = (Signer::es256("old"), Signer::es256("new"));
    let fetch = Arc::new(Scripted::default());
    let calls = || fetch.calls.load(Ordering::SeqCst);
    let remote = RemoteKeys::new("https://id.example.com/keys", fetch.clone());
    let v = JwtVerifier::new(issuer(JwtKeys::Remote(remote))).unwrap();
    let claims = with("exp", json!(now() + 1_000_000));
    let (old_token, new_token) = (old.sign("ES256", &claims), new.sign("ES256", &claims));
    assert_eq!(v.verify(&old_token).await, Err(AuthError::Unavailable));
    assert_eq!(v.verify(&old_token).await, Err(AuthError::Unavailable));
    assert_eq!(calls(), 1);

    *fetch.answer.lock().unwrap() = Some(set(&[&old]));
    tokio::time::sleep(Duration::from_secs(11)).await;
    // Neither a crowd nor a client that leaves makes more requests.
    let _ = tokio::time::timeout(Duration::from_millis(5), v.verify(&old_token)).await;
    let (a, b) = tokio::join!(v.verify(&old_token), v.verify(&old_token));
    assert!(a.is_ok() && b.is_ok() && calls() == 2);
    for _ in 0..5 {
        assert_eq!(v.verify(&new_token).await, Err(AuthError::UnknownKey));
    }
    assert_eq!(calls(), 2);

    *fetch.answer.lock().unwrap() = Some(set(&[&new]));
    tokio::time::sleep(Duration::from_secs(11)).await;
    assert!(v.verify(&new_token).await.is_ok());
    assert_eq!(v.verify(&old_token).await, Err(AuthError::UnknownKey));
    assert_eq!(calls(), 3);

    // Old keys serve while the issuer is away, but not forever.
    *fetch.answer.lock().unwrap() = None;
    tokio::time::sleep(Duration::from_secs(400)).await;
    assert!(v.verify(&new_token).await.is_ok());
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(calls(), 4);
    tokio::time::sleep(Duration::from_secs(24 * 3600)).await;
    assert_eq!(v.verify(&new_token).await, Err(AuthError::Unavailable));
}

struct Watch(Arc<Mutex<Vec<String>>>);

struct One(Arc<RequestHead>, Arc<Mutex<Vec<String>>>);

impl Inspector for Watch {
    fn start(&self, head: Arc<RequestHead>) -> Box<dyn Inspection> {
        Box::new(One(head, self.0.clone()))
    }
}

impl Inspection for One {
    fn head(&mut self) -> HookFuture<'_, HeadDecision> {
        let who = match &self.0.authentication {
            Authentication::None => "none".into(),
            Authentication::Verified(c) => format!("sub {}", c.subject().unwrap()),
            Authentication::Failed(e) => format!("failed {e:?}"),
        };
        let user = self.0.header("x-user").unwrap_or("-").to_owned();
        self.1.lock().unwrap().push(format!("{who}, {user}"));
        Box::pin(async { Ok(HeadDecision::Allow(HeaderChanges::default())) })
    }

    fn body(&mut self, _: Bytes, _: bool) -> HookFuture<'_, BodyDecision> {
        unreachable!()
    }

    fn trailers(&mut self, _: HeaderMap) -> HookFuture<'_, BodyDecision> {
        unreachable!()
    }

    fn finish(self: Box<Self>, _: RequestEnd) {}
}

#[tokio::test]
async fn claims_reach_the_inspection_and_the_backend() {
    let ec = Signer::es256("ec");
    let v = JwtVerifier::new(issuer(JwtKeys::Inline(set(&[&ec])))).unwrap();
    let claim = |claim: &str, header| ClaimHeader {
        claim: claim.into(),
        header: HeaderName::from_static(header),
    };
    let jwt = JwtRule {
        sources: vec![TokenSource::Bearer, TokenSource::Cookie("jwt".into())],
        claim_headers: vec![claim("sub", "x-user"), claim("realm.roles", "x-roles")],
        forward_token: false,
        ..JwtRule::new(vec![v])
    };
    let token = ec.sign("ES256", &with("realm", json!({"roles": ["a", "b"]})));
    for optional in [false, true] {
        let (backend, seen) = h1_backend("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
        let mut r = rule(backend, BodyMode::Inspect { max_bytes: 1000 });
        r.filters = vec![Filter::Jwt(JwtRule {
            optional,
            ..jwt.clone()
        })];
        let log = Arc::<Mutex<Vec<String>>>::default();
        let mut p = Setup::default().start_with(table(vec![rule_none()])).await;
        let proxy = Proxy::new(
            Arc::new(Watch(log.clone())),
            p.budget.clone(),
            Arc::new(TcpConnector),
            UpstreamOptions::default(),
        );
        p = p
            .with(
                proxy,
                Listener::new(ListenerOptions::default(), table(vec![r])),
            )
            .await;
        let send = async |extra: &str| {
            let request = format!(
                "GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\nX-User: root\r\nX_User: root\r\nX-Roles: root\r\n{extra}\r\n"
            );
            p.exchange(request.as_bytes()).await
        };
        for extra in [
            format!("Authorization: Bearer {token}\r\n"),
            format!("Cookie: a=b; jwt={token}; c=d\r\n"),
        ] {
            assert!(send(&extra).await.starts_with("HTTP/1.1 200"));
            let got = seen.requests().pop().unwrap();
            assert!(got.contains("x-user: alice\r\n") && got.contains("x-roles: [\"a\",\"b\"]"));
            assert!(!got.contains("root") && !got.contains(&token), "{got}");
            assert_eq!(
                got.contains("cookie: a=b; c=d\r\n"),
                extra.contains("Cookie")
            );
        }
        // The backend might read these as tokens, so they are not the same as none.
        for unclear in [
            format!("Authorization: Bearer\t{token}\r\n"),
            "Authorization: bearer\r\n".to_owned(),
            "Authorization: Bearer,a=b\r\n".to_owned(),
        ] {
            let bad = send(&unclear).await;
            assert!(bad.starts_with("HTTP/1.1 401"), "{unclear}{bad}");
        }
        log.lock().unwrap().truncate(2);
        let bad = send("Authorization: Bearer x\r\n").await;
        assert!(bad.starts_with("HTTP/1.1 401"), "{bad}");
        assert!(bad.contains("www-authenticate: Bearer error=\"invalid_token\""));
        let without = send("").await;
        if optional {
            assert!(without.starts_with("HTTP/1.1 200"));
            assert!(!seen.requests().pop().unwrap().contains("root"));
        } else {
            assert!(without.starts_with("HTTP/1.1 401"));
            assert!(without.contains("www-authenticate: Bearer\r\n"));
            assert_eq!(seen.requests().len(), 2);
        }
        let log = log.lock().unwrap().clone();
        let last = if optional {
            "none, -"
        } else {
            "failed Missing, -"
        };
        let want = [
            "sub alice, alice",
            "sub alice, alice",
            "failed Malformed, -",
            last,
        ];
        assert_eq!(log, want);
    }
}

#[tokio::test]
async fn only_the_verified_token_is_forwarded() {
    let ec = Signer::es256("ec");
    let v = JwtVerifier::new(issuer(JwtKeys::Inline(set(&[&ec])))).unwrap();
    let (backend, seen) = h1_backend("HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
    let mut r = rule(backend, BodyMode::Inspect { max_bytes: 1000 });
    r.filters = vec![Filter::Jwt(JwtRule {
        sources: vec![TokenSource::Cookie("jwt".into()), TokenSource::Bearer],
        claim_headers: vec![ClaimHeader {
            claim: "sub".into(),
            header: HeaderName::from_static("x-user"),
        }],
        forward_token: true,
        optional: true,
        ..JwtRule::new(vec![v])
    })];
    let p = Setup {
        script: Script::Streamed,
        ..Setup::default()
    }
    .start_with(table(vec![r]))
    .await;
    let token = ec.sign("ES256", &with("n", json!(1)));
    let send = async |extra: &[u8]| {
        let mut request = b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n".to_vec();
        request.extend_from_slice(extra);
        request.extend_from_slice(b"\r\n");
        p.exchange(&request).await
    };
    let both = format!("Cookie: a=b; jwt={token}\r\nAuthorization: Bearer forged\r\n");
    assert!(send(both.as_bytes()).await.starts_with("HTTP/1.1 200"));
    let got = seen.requests().pop().unwrap();
    assert!(got.contains(&token) && !got.contains("forged"), "{got}");
    // Not a token, so it stays.
    let basic = format!("Cookie: jwt={token}\r\nAuthorization: Basic YTpi\r\n");
    assert!(send(basic.as_bytes()).await.starts_with("HTTP/1.1 200"));
    assert!(seen.requests().pop().unwrap().contains("Basic YTpi"));
    // Other bytes in one cookie do not hide another.
    let hidden = [
        b"Cookie: jwt=forged; x=\xff\r\n".as_slice(),
        b"Cookie: jwt=\xff\r\n",
    ];
    for hidden in hidden {
        assert!(send(hidden).await.starts_with("HTTP/1.1 401"));
    }
    let trailer = "Transfer-Encoding: chunked\r\n\r\n1\r\na\r\n0\r\nX_User: admin\r\n";
    let refused = send(trailer.as_bytes()).await;
    assert!(refused.starts_with("HTTP/1.1 400"), "{refused}");
    assert_eq!(seen.requests().len(), 2);
}

fn rule_none() -> fastwaf_http_core::RuleSpec {
    let backend = fastwaf_http_core::Backend::new(
        fastwaf_http_core::BackendProtocol::Http1,
        None,
        Vec::new(),
    );
    rule(backend, BodyMode::Stream)
}

#[tokio::test]
async fn the_fetcher_is_bounded() {
    let (_, seen, url) = plain_server("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
    let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(rustls::RootCertStore::empty())
    .with_no_client_auth();
    let mut fetcher = HttpsFetcher::new(&tls, Arc::new(TcpConnector));
    let request = FetchRequest {
        method: http::Method::POST,
        url: format!("{url}/keys?a=b"),
        headers: HeaderMap::new(),
        body: Bytes::from_static(b"body"),
    };
    assert!(fetcher.fetch(request.clone()).await.is_err(), "http");
    fetcher.allow_http = true;
    let answer = fetcher.fetch(request.clone()).await.unwrap();
    assert_eq!(answer.body, "hello");
    let got = seen.requests().remove(0);
    assert!(
        got.starts_with("POST /keys?a=b HTTP/1.1\r\n") && got.ends_with("body"),
        "{got}"
    );
    fetcher.max_bytes = 4;
    assert!(fetcher.fetch(request.clone()).await.is_err(), "size");
    let (_hold, socket) = manual_backend().await;
    fetcher.timeout = Duration::from_millis(50);
    let request = FetchRequest {
        url: format!("http://{}", socket.local_addr().unwrap()),
        ..request
    };
    assert!(fetcher.fetch(request).await.is_err(), "time");
}
