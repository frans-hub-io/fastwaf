//! The login at a scripted identity provider.

mod common;

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use fastwaf_http_core::{
    Backend, BodyMode, ClaimHeader, Fetch, FetchError, FetchFuture, FetchRequest, FetchResponse,
    Filter, LoginCookies, MatchSpec, Mirror, OidcConfig, OidcLogin, PathMatch, RouteSpec,
    RouteTable,
};
use http::{HeaderName, StatusCode};
use percent_encoding::percent_decode_str;
use serde_json::{Value, json};

const ISSUER: &str = "https://id.example.com";

fn b64(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH);
    now.unwrap().as_secs()
}

fn form(text: &str) -> HashMap<String, String> {
    let decode = |t: &str| percent_decode_str(t).decode_utf8().unwrap().into_owned();
    text.split('&')
        .map(|p| p.split_once('=').unwrap())
        .map(|(n, v)| (decode(n), decode(v)))
        .collect()
}

struct Provider {
    key: EcdsaKeyPair,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    challenge: String,
    nonce: String,
    /// The lifetime of access tokens.
    lifetime: u64,
    /// The refresh token that is good now, once.
    refresh: u32,
    log: Vec<String>,
    down: bool,
}

impl Provider {
    fn token(&self, nonce: &str) -> String {
        let claims = json!({
            "iss": ISSUER, "aud": "shop-1", "sub": "alice", "nonce": nonce,
            "exp": now() + 300, "realm": {"roles": ["admin"]}, "email": "a@example.com",
        });
        let head = json!({"alg": "ES256", "kid": "k"});
        let text = format!("{}.{}", b64(head.to_string()), b64(claims.to_string()));
        let signature = self.key.sign(&SystemRandom::new(), text.as_bytes());
        format!("{text}.{}", b64(signature.unwrap()))
    }

    fn answer(&self, request: &FetchRequest) -> (StatusCode, Value) {
        let mut s = self.state.lock().unwrap();
        match request.url.strip_prefix(ISSUER).unwrap() {
            "/.well-known/openid-configuration" => {
                s.log.push("discovery".into());
                let found = json!({
                    "issuer": ISSUER,
                    "authorization_endpoint": format!("{ISSUER}/auth"),
                    "token_endpoint": format!("{ISSUER}/token"),
                    "jwks_uri": format!("{ISSUER}/keys"),
                    "end_session_endpoint": format!("{ISSUER}/end"),
                });
                (StatusCode::OK, found)
            }
            "/keys" => {
                let p = self.key.public_key().as_ref();
                let key = json!({"kty": "EC", "crv": "P-256", "kid": "k",
                    "x": b64(&p[1..33]), "y": b64(&p[33..])});
                (StatusCode::OK, json!({ "keys": [key] }))
            }
            "/token" => {
                // shop-1:s%3Acret
                let basic = "Basic c2hvcC0xOnMlM0FjcmV0";
                assert_eq!(request.headers["authorization"], basic);
                let grant = form(std::str::from_utf8(&request.body).unwrap());
                s.log.push(grant["grant_type"].clone());
                let good = if grant["grant_type"] == "refresh_token" {
                    grant["refresh_token"] == format!("r{}", s.refresh)
                } else {
                    grant["code"] == "good"
                        && grant["redirect_uri"] == "https://a/oauth2/callback"
                        && b64(digest(&SHA256, grant["code_verifier"].as_bytes())) == s.challenge
                };
                if !good {
                    let error = json!({"error": "invalid_grant"});
                    return (StatusCode::BAD_REQUEST, error);
                }
                s.refresh += 1;
                let tokens = json!({
                    "id_token": self.token(&s.nonce),
                    "access_token": format!("at{}", s.refresh),
                    "refresh_token": format!("r{}", s.refresh),
                    "expires_in": s.lifetime,
                    "token_type": "Bearer",
                });
                (StatusCode::OK, tokens)
            }
            other => panic!("{other}"),
        }
    }
}

struct Net(Arc<Provider>);

impl Fetch for Net {
    fn fetch(&self, request: FetchRequest) -> FetchFuture {
        let me = self.0.clone();
        Box::pin(async move {
            tokio::time::sleep(Duration::from_millis(20)).await;
            if me.state.lock().unwrap().down {
                return Err(FetchError("down".into()));
            }
            let (status, body) = me.answer(&request);
            Ok(FetchResponse {
                status,
                body: body.to_string().into(),
            })
        })
    }
}

/// A browser that keeps cookies.
struct Browser {
    p: Running,
    jar: Mutex<HashMap<String, String>>,
}

impl Browser {
    async fn send(&self, line: &str, extra: &str) -> String {
        let cookies: Vec<String> = {
            let jar = self.jar.lock().unwrap();
            jar.iter().map(|(n, v)| format!("{n}={v}")).collect()
        };
        let request = format!(
            "{line} HTTP/1.1\r\nHost: a\r\nConnection: close\r\nCookie: mine=1; {}\r\n{extra}\r\n",
            cookies.join("; ")
        );
        let answer = self.p.exchange(request.as_bytes()).await;
        let mut jar = self.jar.lock().unwrap();
        for line in answer
            .lines()
            .filter_map(|l| l.strip_prefix("set-cookie: "))
        {
            assert!(line.contains("; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age="));
            assert!(line.starts_with("__Host-fastwaf-session"), "{line}");
            assert!(answer.contains("cache-control: no-store"));
            let (name, value) = line.split(';').next().unwrap().split_once('=').unwrap();
            if value.is_empty() {
                jar.remove(name);
            } else {
                jar.insert(name.into(), value.into());
            }
        }
        answer
    }

    async fn page(&self, target: &str) -> String {
        self.send(&format!("GET {target}"), "Accept: text/html\r\n")
            .await
    }

    /// Logs in up to the redirect back and returns the query of the callback.
    async fn to_provider(&self, idp: &Provider, target: &str) -> String {
        let answer = self.page(target).await;
        let url = location(&answer);
        let query = form(url.strip_prefix(&format!("{ISSUER}/auth?")).unwrap());
        assert_eq!(query["scope"], "openid email");
        assert_eq!(query["code_challenge_method"], "S256");
        let mut s = idp.state.lock().unwrap();
        s.challenge.clone_from(&query["code_challenge"]);
        s.nonce.clone_from(&query["nonce"]);
        query["state"].clone()
    }

    fn cookies(&self) -> usize {
        self.jar.lock().unwrap().len()
    }
}

fn location(answer: &str) -> String {
    assert!(answer.starts_with("HTTP/1.1 303"), "{answer}");
    let line = answer.lines().find_map(|l| l.strip_prefix("location: "));
    line.unwrap().to_owned()
}

fn config(idp: &Arc<Provider>, keys: Vec<Vec<u8>>) -> OidcConfig {
    let fetch = Arc::new(Net(idp.clone()));
    OidcConfig {
        scopes: vec!["email".into()],
        claim_headers: vec![ClaimHeader {
            claim: "realm.roles".into(),
            header: HeaderName::from_static("x-roles"),
        }],
        forward_access_token: true,
        ..OidcConfig::new(ISSUER, "shop-1", "s:cret", keys, fetch)
    }
}

async fn start(lifetime: u64) -> (Browser, Arc<Provider>, Arc<Seen>) {
    let key = EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap();
    let idp = Arc::new(Provider {
        key,
        state: Mutex::new(State {
            lifetime,
            ..State::default()
        }),
    });
    let (backend, seen) = h1_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
    let mut r = rule(backend, BodyMode::Inspect { max_bytes: 1000 });
    let login = OidcLogin::new(config(&idp, vec![vec![1; 32]])).unwrap();
    r.filters = vec![Filter::Oidc(login)];
    let p = Setup::default().start_with(table(vec![r])).await;
    let jar = Mutex::default();
    (Browser { p, jar }, idp, seen)
}

#[tokio::test]
async fn login_session_and_logout() {
    let (b, idp, seen) = start(300).await;
    let answer = b.send("GET /api", "Accept: application/json\r\n").await;
    assert!(answer.starts_with("HTTP/1.1 401"));
    assert!(
        b.send("POST /", "Content-Length: 0\r\n")
            .await
            .starts_with("HTTP/1.1 401")
    );

    let state = b.to_provider(&idp, "//evil.example/x?y=1").await;
    let answer = b
        .page(&format!("/oauth2/callback?code=good&state={state}"))
        .await;
    let back = location(&answer);
    assert!(
        back.starts_with("https://a/") && back.ends_with("evil.example/x?y=1"),
        "{back}"
    );
    assert_eq!(b.cookies(), 1, "the cookie of the login is gone");
    assert!(seen.requests().is_empty());

    let answer = b
        .send("GET /api", "X-Roles: root\r\nAuthorization: x\r\n")
        .await;
    assert!(
        answer.ends_with("ok") && !answer.contains("set-cookie"),
        "{answer}"
    );
    let got = seen.requests().remove(0);
    assert!(got.contains("x-roles: [\"admin\"]") && got.contains("authorization: Bearer at1"));
    assert!(
        got.contains("cookie: mine=1\r\n") && !got.contains("root"),
        "{got}"
    );

    let answer = b
        .send("GET /oauth2/logout", "Sec-Fetch-Site: cross-site\r\n")
        .await;
    assert!(answer.starts_with("HTTP/1.1 403") && b.cookies() == 1);
    let answer = b.page("/oauth2/logout").await;
    assert_eq!(location(&answer), format!("{ISSUER}/end?client_id=shop-1"));
    assert_eq!(b.cookies(), 0);
    let log = idp.state.lock().unwrap().log.clone();
    assert_eq!(log, ["discovery", "authorization_code"]);

    // The inspection comes first.
    *b.p.hook.script.lock().unwrap() = Script::HeadDenies;
    assert!(b.page("/").await.starts_with("HTTP/1.1 403"));
}

#[tokio::test]
async fn forged_callbacks_do_not_log_in() {
    let (b, idp, _) = start(300).await;
    for query in [
        "",
        "code=good",
        "code=good&state=x",
        "code=good&state=x&state=x",
    ] {
        let answer = b.page(&format!("/oauth2/callback?{query}")).await;
        assert!(answer.starts_with("HTTP/1.1 400"), "{answer}");
    }
    let state = b.to_provider(&idp, "/").await;
    let jar = std::mem::take(&mut *b.jar.lock().unwrap());
    let callback = format!("/oauth2/callback?code=good&state={state}");
    // Another browser has no cookie for this state.
    assert!(b.page(&callback).await.starts_with("HTTP/1.1 400"));
    for (query, spoil) in [
        ("code=bad", false),
        ("error=access_denied", false),
        ("code=good&iss=https://other.example.com", false),
        ("code=good", true),
    ] {
        *b.jar.lock().unwrap() = jar.clone();
        if spoil {
            idp.state.lock().unwrap().nonce = "other".into();
        }
        let answer = b
            .page(&format!("/oauth2/callback?{query}&state={state}"))
            .await;
        assert!(answer.starts_with("HTTP/1.1 403"), "{query} {answer}");
        assert_eq!(b.cookies(), 0);
    }
    // A cookie that was changed, or made for the login, is no session.
    let (_, login) = jar.iter().next().unwrap();
    for value in [login.clone(), "AAAA".into(), format!("{login}A")] {
        let mut forged = HashMap::new();
        forged.insert("__Host-fastwaf-session".to_owned(), value);
        *b.jar.lock().unwrap() = forged;
        assert!(b.send("GET /", "").await.starts_with("HTTP/1.1 401"));
    }
}

#[tokio::test]
async fn sessions_are_refreshed_once() {
    let (b, idp, seen) = start(1).await;
    let state = b.to_provider(&idp, "/").await;
    b.page(&format!("/oauth2/callback?code=good&state={state}"))
        .await;
    let old = b.jar.lock().unwrap().clone();
    let (one, two) = tokio::join!(b.send("GET /", ""), b.send("GET /", ""));
    for answer in [one, two] {
        assert!(
            answer.ends_with("ok") && answer.contains("set-cookie"),
            "{answer}"
        );
    }
    let count = || {
        idp.state
            .lock()
            .unwrap()
            .log
            .iter()
            .filter(|l| *l == "refresh_token")
            .count()
    };
    assert_eq!(count(), 1);
    assert!(seen.requests().iter().all(|r| r.contains("Bearer at2")));

    // While the provider is away a session lives as long as its token.
    idp.state.lock().unwrap().down = true;
    assert!(b.send("GET /", "").await.starts_with("HTTP/1.1 200"));
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(b.send("GET /", "").await.starts_with("HTTP/1.1 503"));

    // A session the provider ended is over.
    {
        let mut s = idp.state.lock().unwrap();
        s.down = false;
        s.refresh += 1;
    }
    assert!(b.send("GET /", "").await.starts_with("HTTP/1.1 401"));
    assert!(b.page("/").await.starts_with("HTTP/1.1 303"));
    assert_ne!(old, *b.jar.lock().unwrap());
}

#[tokio::test]
async fn cookie_keys_rotate() {
    let (b, idp, _) = start(300).await;
    let state = b.to_provider(&idp, "/").await;
    b.page(&format!("/oauth2/callback?code=good&state={state}"))
        .await;
    for (keys, status) in [
        (vec![vec![2; 32], vec![1; 32]], "200"),
        (vec![vec![2; 32]], "401"),
    ] {
        let (backend, _) = h1_backend("HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok").await;
        let mut r = rule(backend, BodyMode::Stream);
        r.filters = vec![Filter::Oidc(OidcLogin::new(config(&idp, keys)).unwrap())];
        b.p.listener.set_routes(table(vec![r]));
        let answer = b.send("GET /", "").await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")),
            "{answer}"
        );
    }
    assert!(OidcLogin::new(config(&idp, vec![vec![1; 31]])).is_err());
    assert!(OidcLogin::new(config(&idp, vec![])).is_err());
}

const ANSWER: &str = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";

/// A route with the login on every path but `/open`, for `host`.
fn beside(login: &Arc<OidcLogin>, main: Arc<Backend>, open: Arc<Backend>, host: &str) -> RouteSpec {
    let body = BodyMode::Inspect { max_bytes: 1000 };
    let mut guarded = rule(main, body);
    guarded.filters = vec![Filter::Oidc(Arc::clone(login))];
    let mut open = rule(open, body);
    open.matches = vec![MatchSpec {
        path: Some(PathMatch::Prefix("/open".into())),
        ..MatchSpec::default()
    }];
    RouteSpec {
        id: format!("test/{host}"),
        created: 0,
        hostnames: vec![host.into()],
        rules: vec![guarded, open],
    }
}

#[tokio::test]
async fn the_cookies_of_a_login_stay_off_the_other_rules_of_its_host() {
    let (b, idp, _) = start(300).await;
    let state = b.to_provider(&idp, "/").await;
    b.page(&format!("/oauth2/callback?code=good&state={state}"))
        .await;
    let mut jar = b.jar.lock().unwrap().clone();
    jar.insert("__Host-fastwaf-session.login-x".into(), "1".into());
    jar.insert("__Host-fastwaf-sessions".into(), "app".into());
    *b.jar.lock().unwrap() = jar;

    let login = OidcLogin::new(config(&idp, vec![vec![1; 32]])).unwrap();
    let (main, at_main) = h1_backend(ANSWER).await;
    let (open, at_open) = h1_backend(ANSWER).await;
    let (copy, at_copy) = h1_backend(ANSWER).await;
    let mut route = beside(&login, main.clone(), open.clone(), "a");
    route.rules[1].filters = vec![Filter::Mirror(Mirror {
        backend: copy,
        numerator: 1,
        denominator: 1,
    })];
    b.p.listener
        .set_routes(RouteTable::compile(&[route]).unwrap());
    assert!(b.send("GET /in", "").await.ends_with("ok"));
    assert!(b.send("GET /open/x", "").await.ends_with("ok"));
    let kept = ["mine=1", "__Host-fastwaf-sessions=app"];
    for seen in [&at_main, &at_open, &at_copy] {
        let got = eventually(seen).await;
        assert!(kept.iter().all(|k| got.contains(k)), "{got}");
        assert!(!got.contains("fastwaf-session="), "{got}");
        assert!(!got.contains("fastwaf-session.login"), "{got}");
    }

    // The same for a login that another listener has, and only on its hosts.
    let other = beside(&login, main, open.clone(), "a");
    for (host, hidden) in [("a", true), ("b", false)] {
        let mut r = rule(open.clone(), BodyMode::Stream);
        r.filters = Vec::new();
        let mut elsewhere = other.clone();
        elsewhere.hostnames = vec![host.into()];
        let logins = LoginCookies::of(None, &[elsewhere]);
        b.p.listener.set_routes(table(vec![r]).with_logins(&logins));
        assert!(b.send("GET /open/y", "").await.ends_with("ok"));
        let got = eventually(&at_open).await;
        assert_eq!(!got.contains("fastwaf-session="), hidden, "{got}");
    }
}

/// The latest request that a backend saw.
async fn eventually(seen: &Seen) -> String {
    for _ in 0..200 {
        if let Some(r) = seen.requests().pop() {
            return r;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("no request")
}

#[tokio::test]
async fn a_session_ends_by_the_duration_of_each_rule() {
    let (b, idp, _) = start(300).await;
    let state = b.to_provider(&idp, "/").await;
    b.page(&format!("/oauth2/callback?code=good&state={state}"))
        .await;
    tokio::time::sleep(Duration::from_millis(2100)).await;
    let (backend, _) = h1_backend(ANSWER).await;
    for (seconds, status) in [(3600, "200"), (1, "401"), (24 * 3600, "200")] {
        let mut config = config(&idp, vec![vec![1; 32]]);
        config.session_lifetime = Duration::from_secs(seconds);
        let mut r = rule(backend.clone(), BodyMode::Stream);
        r.filters = vec![Filter::Oidc(OidcLogin::new(config).unwrap())];
        b.p.listener.set_routes(table(vec![r]));
        let answer = b.send("GET /", "").await;
        assert!(
            answer.starts_with(&format!("HTTP/1.1 {status}")),
            "{seconds}: {answer}"
        );
    }
}
