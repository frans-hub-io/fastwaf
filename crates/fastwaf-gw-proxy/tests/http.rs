//! HTTP and HTTPS listeners end to end: gateway snapshots in, real sockets, the real WAF engine.

mod common;

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::*;
use fastwaf_core::{Digest, RouteKind};
use fastwaf_gw_model::http::*;
use fastwaf_gw_model::ir::*;
use fastwaf_gw_model::{ListenerId, RouteId};
use fastwaf_http_core::http3_client::Client;
use fastwaf_ir::{
    BindingTableIr, ExtensionIr, ExtensionRef, PolicyIr, RouteBindingIr, SettingsIr, TestModeIr,
    UnmappedAction, UnmappedBindingIr, to_canonical_vec,
};
use fastwaf_snapshot::{Manifest, ObjectKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ATTACK: &str = "/orders?id=1%27%20OR%20%271%27%3D%271";

/// An HTTP/1.1 backend that answers with its name and records the request heads.
async fn web(name: &'static str) -> (SocketAddr, Seen) {
    web_with(name, "").await
}

type Seen = Arc<Mutex<Vec<String>>>;

/// The same with more response headers, each with its line end.
async fn web_with(name: &'static str, headers: &'static str) -> (SocketAddr, Seen) {
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let mut raw = Vec::new();
                let mut buf = [0; 4096];
                while !raw.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                log.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&raw).to_ascii_lowercase());
                let answer = format!(
                    "HTTP/1.1 200 OK\r\n{headers}content-length: {}\r\n\r\n{name}",
                    name.len()
                );
                let _ = s.write_all(answer.as_bytes()).await;
            });
        }
    });
    (addr, seen)
}

struct Site {
    world: World,
    /// The policy names a rule set that is not in the snapshot.
    broken: bool,
    bound: Vec<&'static str>,
    extensions: Vec<ExtensionIr>,
}

impl Site {
    fn new() -> Self {
        Site {
            world: World::new(),
            broken: false,
            bound: Vec::new(),
            extensions: Vec::new(),
        }
    }

    fn http_listener(&mut self, id: u32, port: u16, protocol: L4Protocol, host: Option<&str>) {
        let l = self.world.listener(id, &format!("l{id}"), port, protocol);
        l.hostname = host.map(str::to_owned);
        l.http = Some(HttpListenerIr::default());
    }

    /// A route `name` for every path on `listener`, with a policy.
    fn route(&mut self, id: u32, name: &'static str, listener: u32, host: &str, to: SocketAddr) {
        let endpoints = self.world.endpoints(name, to);
        self.world.http_routes.retain(|r| r.id != RouteId(id));
        self.world.http_routes.push(HttpRouteIr {
            id: RouteId(id),
            kind: RouteKindIr::Http,
            namespace: "shop".into(),
            name: name.into(),
            attachments: vec![HttpAttachmentIr {
                listener: ListenerId(listener),
                hostnames: vec![host.into()],
            }],
            rules: vec![HttpRuleIr {
                index: 0,
                name: None,
                matches: vec![HttpMatchIr {
                    path: HttpPathIr::Prefix { value: "/".into() },
                    method: None,
                    headers: vec![],
                    query: vec![],
                }],
                request_headers: None,
                response_headers: None,
                rewrite: None,
                timeouts: RuleTimeoutsIr::default(),
                connect_retries: None,
                features: None,
                action: HttpActionIr::Forward {
                    backends: vec![HttpBackendIr {
                        weight: 1,
                        target: HttpTargetIr::Service {
                            endpoints,
                            protocol: AppProtocolIr::Http1,
                            tls: None,
                        },
                    }],
                },
            }],
        });
        self.world.http_routes.sort_by_key(|r| r.id);
        if !self.bound.contains(&name) {
            self.bound.push(name);
        }
    }

    /// The optional features of the only rule of route `id`.
    fn features(&mut self, id: u32) -> &mut RuleFeaturesIr {
        let route = self
            .world
            .http_routes
            .iter_mut()
            .find(|r| r.id == RouteId(id));
        route.unwrap().rules[0].features.get_or_insert_default()
    }

    /// Adds the WAF part: the base rules for every route in `bound`, nothing for others.
    fn policies(&mut self) {
        let b = &mut self.world.builder;
        let mut add = |kind, bytes: Vec<u8>| b.add_waf(kind, bytes.into(), None).unwrap();
        let rules = fastwaf_rules::load_rule_set_yaml(
            fastwaf_rules::BASE_RULES_YAML.as_bytes(),
            &fastwaf_rules::LoadLimits::default(),
        )
        .unwrap()
        .rule_set;
        let rules = add(ObjectKind::Ruleset, to_canonical_vec(&rules).unwrap());
        let mut policy = PolicyIr::with_defaults(if self.broken {
            Digest::from_bytes([7; 32])
        } else {
            rules
        });
        for e in &self.extensions {
            let bytes = to_canonical_vec(e).unwrap().into();
            let digest = b.add_waf(ObjectKind::Extension, bytes, Some(&e.plugin));
            policy.extensions.push(ExtensionRef {
                plugin: e.plugin.clone(),
                digest: digest.unwrap(),
            });
        }
        let mut add = |kind, bytes: Vec<u8>| b.add_waf(kind, bytes.into(), None).unwrap();
        let policy = add(ObjectKind::Policy, to_canonical_vec(&policy).unwrap());
        let mut names = self.bound.clone();
        names.sort_unstable();
        let bindings = BindingTableIr {
            routes: names
                .iter()
                .map(|name| RouteBindingIr {
                    kind: RouteKind::HttpRoute,
                    namespace: "shop".into(),
                    name: (*name).into(),
                    rule: None,
                    policy,
                })
                .collect(),
            glue: vec![],
            unmapped: UnmappedBindingIr {
                action: UnmappedAction::FailClosed,
                policy: None,
            },
        };
        let settings = SettingsIr {
            unmapped_action: UnmappedAction::FailClosed,
            baseline_policy: policy,
            allow_sample_permille: 0,
            test_mode: TestModeIr::default(),
            runtime: None,
        };
        self.world.settings.waf = Some(WafRefIr {
            settings: add(ObjectKind::Settings, to_canonical_vec(&settings).unwrap()),
            bindings: add(ObjectKind::Bindings, to_canonical_vec(&bindings).unwrap()),
        });
    }

    fn seal(&mut self) -> (Manifest, HashMap<Digest, Arc<[u8]>>) {
        let without_waf = self.world.builder.clone();
        self.policies();
        let sealed = self.world.seal();
        self.world.builder = without_waf;
        sealed
    }

    async fn apply(&mut self, proxy: &fastwaf_gw_proxy::Proxy) {
        let (manifest, objects) = self.seal();
        assert!(proxy.apply(&manifest, &objects).await.unwrap().is_empty());
    }
}

/// Sends a request on an open connection and reads one answer with its `Content-Length`.
async fn ask<S>(s: &mut S, host: &str, path: &str) -> (u16, String)
where
    S: AsyncReadExt + AsyncWriteExt + Unpin,
{
    let request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    s.write_all(request.as_bytes()).await.unwrap();
    answer(s).await
}

async fn answer<S: AsyncReadExt + Unpin>(s: &mut S) -> (u16, String) {
    let read = async {
        let mut raw = Vec::new();
        let mut buf = [0; 4096];
        loop {
            let text = String::from_utf8_lossy(&raw).into_owned();
            if let Some((head, body)) = text.split_once("\r\n\r\n") {
                let length = head
                    .lines()
                    .find_map(|l| {
                        let (name, value) = l.split_once(':')?;
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap_or(0);
                if body.len() >= length {
                    let status = head.split(' ').nth(1).unwrap().parse().unwrap();
                    return (status, body.to_owned());
                }
            }
            match s.read(&mut buf).await {
                Ok(n) if n > 0 => raw.extend_from_slice(&buf[..n]),
                _ => return (0, text),
            }
        }
    };
    tokio::time::timeout(Duration::from_secs(10), read)
        .await
        .expect("an answer in time")
}

#[tokio::test]
async fn serves_a_route_with_its_policy_and_switches_both_on_an_open_connection() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (one, seen) = web("one").await;
    let (two, _) = web("two").await;
    let mut site = Site::new();
    site.http_listener(1, port, L4Protocol::Http, None);
    site.route(1, "orders", 1, "shop.example.com", one);
    site.apply(&proxy).await;

    let mut c = connect(port).await;
    assert_eq!(
        ask(&mut c, "shop.example.com", "/orders?id=1").await,
        (200, "one".into())
    );
    assert_eq!(ask(&mut c, "other.example.com", "/").await.0, 404);
    let mut attacker = connect(port).await;
    assert_eq!(ask(&mut attacker, "shop.example.com", ATTACK).await.0, 403);
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "only the clean request reached the backend"
    );

    site.route(1, "orders", 1, "shop.example.com", two);
    site.apply(&proxy).await;
    assert_eq!(
        ask(&mut c, "shop.example.com", "/").await,
        (200, "two".into())
    );

    // The connection settings change: new connections get them, the open one the new routes.
    site.world
        .listener_mut(1)
        .http
        .as_mut()
        .unwrap()
        .timeouts
        .keep_alive_ms = 5_000;
    site.route(1, "orders", 1, "shop.example.com", one);
    site.apply(&proxy).await;
    assert_eq!(
        ask(&mut c, "shop.example.com", "/").await,
        (200, "one".into())
    );

    // A route no policy is bound to is refused, not served unprotected.
    site.bound.clear();
    site.apply(&proxy).await;
    assert_eq!(ask(&mut c, "shop.example.com", "/").await.0, 503);
    let metrics = proxy.ctx.http.encode_metrics();
    assert!(metrics.contains("fastwaf_requests_total"), "{metrics}");
}

#[tokio::test]
async fn listeners_on_one_port_do_not_share_routes() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (narrow, _) = web("narrow").await;
    let (wide, _) = web("wide").await;
    let mut site = Site::new();
    site.http_listener(1, port, L4Protocol::Http, Some("*.example.com"));
    site.http_listener(2, port, L4Protocol::Http, Some("shop.example.com"));
    site.route(1, "wide", 1, "*.example.com", wide);
    site.route(2, "narrow", 2, "shop.example.com", narrow);
    site.apply(&proxy).await;
    let mut c = connect(port).await;
    assert_eq!(ask(&mut c, "shop.example.com", "/").await.1, "narrow");
    assert_eq!(ask(&mut c, "www.example.com", "/").await.1, "wide");
    site.world.http_routes.retain(|r| r.id != RouteId(2));
    site.apply(&proxy).await;
    assert_eq!(
        ask(&mut c, "shop.example.com", "/").await.0,
        404,
        "the name still belongs to the narrower listener"
    );
}

#[tokio::test]
async fn listeners_on_one_port_keep_their_cidr_lists() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (www, _) = web("www").await;
    let (admin, seen) = web("admin").await;
    let mut site = Site::new();
    site.http_listener(1, port, L4Protocol::Http, Some("www.example.com"));
    site.http_listener(2, port, L4Protocol::Http, Some("admin.example.com"));
    site.http_listener(3, port, L4Protocol::Http, Some("old.example.com"));
    site.world.listener_mut(2).limits.allow_cidrs = vec!["127.0.0.2/32".parse().unwrap()];
    site.world.listener_mut(3).limits.deny_cidrs = vec!["127.0.0.1/32".parse().unwrap()];
    site.route(1, "www", 1, "www.example.com", www);
    site.route(2, "admin", 2, "admin.example.com", admin);
    site.route(3, "old", 3, "old.example.com", www);
    site.apply(&proxy).await;
    let mut c = connect(port).await;
    assert_eq!(ask(&mut c, "www.example.com", "/").await.0, 200);
    assert_eq!(ask(&mut c, "admin.example.com", "/").await.0, 403);
    assert_eq!(ask(&mut c, "old.example.com", "/").await.0, 403);
    assert!(seen.lock().unwrap().is_empty());
    let mut allowed = connect_from(2, port).await;
    assert_eq!(ask(&mut allowed, "admin.example.com", "/").await.0, 200);

    // A changed list holds for open connections too.
    site.world.listener_mut(2).limits.allow_cidrs = vec!["127.0.0.1/32".parse().unwrap()];
    site.apply(&proxy).await;
    assert_eq!(ask(&mut c, "admin.example.com", "/").await.0, 200);
    assert_eq!(ask(&mut allowed, "admin.example.com", "/").await.0, 403);
}

#[tokio::test]
async fn https_shares_a_port_with_tls_passthrough() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (shop, seen) = web("shop").await;
    let raw = tls_backend("b", b"raw").await;
    let mut site = Site::new();
    site.http_listener(1, port, L4Protocol::Https, Some("a.example.com"));
    let cert = site.world.cert("a");
    site.world.terminate(1, vec![cert]);
    site.world
        .listener(2, "raw", port, L4Protocol::Tls)
        .hostname = Some("b.example.com".into());
    site.world.passthrough(2);
    let to = site.world.endpoints("raw", raw);
    site.world
        .route(9, RouteKindIr::Tls, &[2], &[(to, 1)], &["b.example.com"]);
    site.route(1, "shop", 1, "a.example.com", shop);
    site.apply(&proxy).await;

    let mut tls = tls_connect(port, "a.example.com", client_config(None))
        .await
        .unwrap();
    assert_eq!(
        ask(&mut tls, "a.example.com", "/").await,
        (200, "shop".into())
    );
    assert!(seen.lock().unwrap()[0].contains("x-forwarded-proto: https"));
    let mut other = tls_connect(port, "b.example.com", client_config(None))
        .await
        .unwrap();
    assert_eq!(read_tag(&mut other, 3).await.unwrap(), b"raw");
    assert_eq!(ask(&mut tls, "b.example.com", "/").await.0, 421);
}

#[tokio::test]
async fn source_rules_use_the_address_of_the_proxy_header_and_hold_per_host() {
    let (proxy, log) = start_proxy_with_places();
    let port = free_port();
    let (www, _) = web("www").await;
    let (admin, seen) = web("admin").await;
    let mut site = Site::new();
    for (id, host) in [(1, "www.example.com"), (2, "admin.example.com")] {
        site.http_listener(id, port, L4Protocol::Http, Some(host));
        let l = site.world.listener_mut(id);
        let a = &mut l.http.as_mut().unwrap().client_address;
        a.proxy_protocol = true;
        a.trusted_proxies = vec!["127.0.0.0/8".parse().unwrap()];
    }
    site.world.listener_mut(1).limits.source_rules =
        vec![source_rule("watch", &["UA", "ZZ"], &[], false)];
    site.world.listener_mut(2).limits.source_rules = vec![source_rule("home", &["UA"], &[], true)];
    // The proxy in front is in none of these countries, and its own does not count.
    let markets = source_rule("markets", &["UA", "PL"], &[], true);
    site.world.listener_mut(1).limits.source_rules.push(markets);
    site.route(1, "www", 1, "www.example.com", www);
    site.route(2, "admin", 2, "admin.example.com", admin);
    site.apply(&proxy).await;

    let mut c = connect(port).await;
    c.write_all(b"PROXY TCP4 203.0.113.5 198.51.100.1 4000 80\r\n")
        .await
        .unwrap();
    assert_eq!(ask(&mut c, "www.example.com", "/").await.0, 200);
    assert_eq!(ask(&mut c, "admin.example.com", "/").await.0, 403);
    assert!(seen.lock().unwrap().is_empty());
    let logged: Vec<_> = {
        let log = log.lock().unwrap();
        log.iter()
            .filter(|e| e.kind == "l4_source_rule")
            .cloned()
            .collect()
    };
    assert_eq!(logged.len(), 1);
    assert_eq!(logged[0].source, "203.0.113.5".parse().ok());
    assert_eq!(logged[0].asn, Some(64500));
}

#[tokio::test]
async fn proxy_protocol_gives_the_client_address() {
    let (proxy, log) = start_proxy();
    let port = free_port();
    let (to, seen) = web("shop").await;
    let mut site = Site::new();
    site.http_listener(1, port, L4Protocol::Http, None);
    {
        let l = site.world.listener_mut(1);
        l.limits.deny_cidrs = vec!["203.0.113.66/32".parse().unwrap()];
        let a = &mut l.http.as_mut().unwrap().client_address;
        a.proxy_protocol = true;
        a.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    }
    site.route(1, "shop", 1, "shop.example.com", to);
    site.apply(&proxy).await;

    let mut c = connect(port).await;
    c.write_all(b"PROXY TCP4 203.0.113.5 198.51.100.1 4000 80\r\n")
        .await
        .unwrap();
    assert_eq!(ask(&mut c, "shop.example.com", "/").await.0, 200);
    assert!(seen.lock().unwrap()[0].contains("x-forwarded-for: 203.0.113.5"));

    let mut denied = connect(port).await;
    denied
        .write_all(b"PROXY TCP4 203.0.113.66 198.51.100.1 4000 80\r\n")
        .await
        .unwrap();
    assert!(
        closed_within(&mut denied, Duration::from_secs(5))
            .await
            .is_some()
    );
    eventually("l4_refused", Duration::from_secs(5), || {
        audit_count(&log, "l4_refused") == 1
    })
    .await;

    let mut untrusted = connect_from(2, port).await;
    assert!(
        closed_within(&mut untrusted, Duration::from_secs(5))
            .await
            .is_some()
    );
    let mut without = connect(port).await;
    without
        .write_all(b"GET / HTTP/1.1\r\nHost: shop.example.com\r\n\r\n")
        .await
        .unwrap();
    assert!(
        closed_within(&mut without, Duration::from_secs(5))
            .await
            .is_some()
    );
    assert_eq!(seen.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_tls_listener_judges_the_client_a_trusted_proxy_names() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let raw = tls_backend("b", b"raw").await;
    let mut site = Site::new();
    site.http_listener(1, port, L4Protocol::Https, Some("a.example.com"));
    let cert = site.world.cert("a");
    site.world.terminate(1, vec![cert]);
    let a = &mut site
        .world
        .listener_mut(1)
        .http
        .as_mut()
        .unwrap()
        .client_address;
    a.proxy_protocol = true;
    a.trusted_proxies = vec!["127.0.0.1/32".parse().unwrap()];
    site.world
        .listener(2, "raw", port, L4Protocol::Tls)
        .hostname = Some("b.example.com".into());
    site.world.passthrough(2);
    site.world.listener_mut(2).limits.deny_cidrs = vec!["203.0.113.66/32".parse().unwrap()];
    let to = site.world.endpoints("raw", raw);
    site.world
        .route(9, RouteKindIr::Tls, &[2], &[(to, 1)], &["b.example.com"]);
    site.apply(&proxy).await;

    for (client, served) in [("203.0.113.5", true), ("203.0.113.66", false)] {
        let mut tcp = connect(port).await;
        let header = format!("PROXY TCP4 {client} 198.51.100.1 4000 443\r\n");
        tcp.write_all(header.as_bytes()).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from("b.example.com").unwrap();
        let tls = tokio_rustls::TlsConnector::from(client_config(None));
        let got = tokio::time::timeout(Duration::from_secs(5), tls.connect(name, tcp))
            .await
            .unwrap();
        assert_eq!(got.is_ok(), served, "{client}");
    }
}

#[tokio::test]
async fn an_observe_override_records_and_forwards() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (to, seen) = web("shop").await;
    let mut site = Site::new();
    site.http_listener(1, port, L4Protocol::Http, None);
    {
        let l = site.world.listener_mut(1);
        l.mode = ListenerMode::Observe;
        l.override_until = Some(unix_now() + 3);
    }
    site.route(1, "shop", 1, "shop.example.com", to);
    site.apply(&proxy).await;
    let mut c = connect(port).await;
    assert_eq!(ask(&mut c, "shop.example.com", ATTACK).await.0, 200);
    assert_eq!(seen.lock().unwrap().len(), 1);
    tokio::time::sleep(Duration::from_millis(3_500)).await;
    assert_eq!(ask(&mut c, "shop.example.com", ATTACK).await.0, 403);
}

#[tokio::test]
async fn a_snapshot_that_cannot_be_served_changes_nothing() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (one, _) = web("one").await;
    let (two, _) = web("two").await;
    let mut site = Site::new();
    site.http_listener(1, port, L4Protocol::Http, None);
    site.route(1, "shop", 1, "shop.example.com", one);
    site.apply(&proxy).await;
    let mut c = connect(port).await;
    assert_eq!(ask(&mut c, "shop.example.com", "/").await.1, "one");

    site.route(1, "shop", 1, "shop.example.com", two);
    site.broken = true;
    let (manifest, objects) = site.seal();
    assert!(proxy.apply(&manifest, &objects).await.is_err());
    assert_eq!(ask(&mut c, "shop.example.com", "/").await.1, "one");
}

fn unix_now() -> i64 {
    i64::try_from(fastwaf_gw_proxy::audit::now_ms() / 1000).unwrap()
}

/// Sends one request on its own connection and reads everything: the head in lower case and the
/// body.
async fn fetch(port: u16, request: &str) -> (String, Vec<u8>) {
    let mut c = connect(port).await;
    let request = format!("{request}\r\nHost: shop.example.com\r\nConnection: close\r\n\r\n");
    c.write_all(request.as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    let read = tokio::time::timeout(Duration::from_secs(10), c.read_to_end(&mut raw));
    read.await.expect("an answer in time").unwrap();
    let end = raw.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
    let head = String::from_utf8_lossy(&raw[..end]).to_ascii_lowercase();
    (head, raw[end + 4..].to_vec())
}

async fn shop(port: u16, to: SocketAddr) -> Site {
    let mut site = Site::new();
    site.http_listener(1, port, L4Protocol::Http, None);
    site.route(1, "shop", 1, "shop.example.com", to);
    site
}

/// An Ed25519 key that signs tokens of `https://id.example.com` for `shop`.
struct Signer(aws_lc_rs::signature::Ed25519KeyPair);

impl Signer {
    fn new() -> Self {
        Signer(aws_lc_rs::signature::Ed25519KeyPair::generate().unwrap())
    }

    fn jwks(&self) -> String {
        use aws_lc_rs::signature::KeyPair as _;
        let x = base64url(self.0.public_key().as_ref());
        format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k","x":"{x}"}}]}}"#)
    }

    fn token(&self) -> String {
        let claims = format!(
            r#"{{"iss":"https://id.example.com","aud":"shop","sub":"jane","exp":{}}}"#,
            unix_now() + 300
        );
        let head = base64url(br#"{"alg":"EdDSA","kid":"k"}"#);
        let text = format!("{head}.{}", base64url(claims.as_bytes()));
        let signature = base64url(self.0.sign(text.as_bytes()).as_ref());
        format!("{text}.{signature}")
    }
}

fn base64url(bytes: &[u8]) -> String {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn tokens(keys: JwtKeysIr) -> Option<AuthenticationIr> {
    Some(AuthenticationIr::Jwt(JwtIr {
        issuers: vec![JwtIssuerIr {
            issuer: "https://id.example.com".into(),
            audiences: vec!["shop".into()],
            algorithms: vec![JwtAlgorithmIr::EdDSA],
            keys,
            clock_skew_seconds: 30,
        }],
        sources: vec![TokenSourceIr::Bearer],
        optional: false,
        claim_headers: vec![ClaimHeaderIr {
            claim: "sub".into(),
            header: "x-user".into(),
        }],
        forward_token: false,
    }))
}

#[tokio::test]
async fn cors_mirrors_and_compression_of_a_rule() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (to, seen) = web_with("a page", "content-type: text/plain\r\n").await;
    let (copy, copies) = web("copy").await;
    let mut site = shop(port, to).await;
    let endpoints = site.world.endpoints("copy", copy);
    *site.features(1) = RuleFeaturesIr {
        cors: Some(CorsIr {
            allow_origins: vec!["https://app.example.com".into()],
            allow_credentials: false,
            allow_methods: vec!["PUT".into()],
            allow_headers: vec![],
            expose_headers: vec![],
            max_age: 60,
        }),
        mirrors: vec![MirrorIr {
            target: HttpTargetIr::Service {
                endpoints,
                protocol: AppProtocolIr::Http1,
                tls: None,
            },
            numerator: 1,
            denominator: 1,
        }],
        compression: Some(CompressionIr {
            encodings: vec![ContentCodingIr::Gzip],
            types: vec![],
            min_bytes: 0,
            sensitive: false,
        }),
        ..RuleFeaturesIr::default()
    };
    site.apply(&proxy).await;
    let origin = "Origin: https://app.example.com\r\n";
    let (head, _) = fetch(
        port,
        &format!("OPTIONS / HTTP/1.1\r\n{origin}Access-Control-Request-Method: PUT"),
    )
    .await;
    assert!(head.contains("access-control-allow-methods: put"), "{head}");
    assert!(seen.lock().unwrap().is_empty(), "a preflight stays here");
    let (head, body) = fetch(
        port,
        &format!("GET / HTTP/1.1\r\n{origin}Accept-Encoding: gzip"),
    )
    .await;
    assert!(head.contains("access-control-allow-origin: https://app.example.com"));
    assert!(head.contains("content-encoding: gzip"), "{head}");
    assert!(body != b"a page");
    eventually("the copy", Duration::from_secs(5), || {
        copies.lock().unwrap().len() == 1
    })
    .await;
}

#[tokio::test]
async fn a_rule_with_tokens_refuses_others() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (to, seen) = web("shop").await;
    let signer = Signer::new();
    let mut site = shop(port, to).await;
    site.features(1).authentication = tokens(JwtKeysIr::Inline {
        jwks: signer.jwks(),
    });
    site.apply(&proxy).await;
    let (head, _) = fetch(port, "GET / HTTP/1.1").await;
    assert!(head.starts_with("http/1.1 401"), "{head}");
    let bearer = format!(
        "GET / HTTP/1.1\r\nX-User: root\r\nAuthorization: Bearer {}",
        signer.token()
    );
    let (head, _) = fetch(port, &bearer).await;
    assert!(head.starts_with("http/1.1 200"), "{head}");
    let (head, _) = fetch(port, &bearer.replace("GET /", &format!("GET {ATTACK}"))).await;
    assert!(head.starts_with("http/1.1 403"), "{head}");
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen.len(), 1);
        assert!(seen[0].contains("x-user: jane") && !seen[0].contains("root"));
        assert!(!seen[0].contains("authorization"));
    }

    // Keys the proxy cannot use cost the rule, not the snapshot.
    site.features(1).authentication = tokens(JwtKeysIr::Inline { jwks: "{}".into() });
    site.apply(&proxy).await;
    assert!(fetch(port, &bearer).await.0.starts_with("http/1.1 500"));
}

/// A server of `body` with TLS on 127.0.0.1, the PEM of its CA, and the requests it got.
async fn key_server(body: String) -> (SocketAddr, String, Seen) {
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair, SanType};
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
    let key = KeyPair::generate().unwrap();
    let mut leaf = CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf.subject_alt_names.push(SanType::IpAddress(LOCAL));
    let leaf = leaf
        .signed_by(&key, &Issuer::from_params(&ca, &ca_key))
        .unwrap();
    let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = rustls::ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![leaf.der().clone()], key)
        .unwrap();
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Seen::default();
    let log = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            let Ok(mut s) = acceptor.accept(s).await else {
                continue;
            };
            let mut buf = [0; 4096];
            let n = s.read(&mut buf).await.unwrap_or(0);
            log.lock()
                .unwrap()
                .push(String::from_utf8_lossy(&buf[..n]).into_owned());
            let head = format!("HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n", body.len());
            let _ = s.write_all(format!("{head}{body}").as_bytes()).await;
            let _ = s.shutdown().await;
        }
    });
    (addr, ca_pem, seen)
}

#[tokio::test]
async fn remote_keys_are_fetched_from_permitted_addresses_and_kept_across_snapshots() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (to, _) = web("shop").await;
    let signer = Signer::new();
    let (keys, ca_pem, asked) = key_server(signer.jwks()).await;
    let mut site = shop(port, to).await;
    let remote = |path: &str| JwtKeysIr::Remote {
        url: format!("https://{keys}{path}"),
        ca_pem: Some(ca_pem.clone()),
    };
    site.world.settings.fetch = Some(FetchIr::default());
    site.features(1).authentication = tokens(remote("/a"));
    site.apply(&proxy).await;
    let bearer = format!("GET / HTTP/1.1\r\nAuthorization: Bearer {}", signer.token());
    let (head, _) = fetch(port, &bearer).await;
    assert!(head.starts_with("http/1.1 503"), "not permitted: {head}");
    assert!(asked.lock().unwrap().is_empty());

    site.world.settings.fetch = Some(FetchIr {
        allowed_cidrs: vec!["127.0.0.0/8".parse().unwrap()],
    });
    site.features(1).authentication = tokens(remote("/b"));
    site.apply(&proxy).await;
    assert!(fetch(port, &bearer).await.0.starts_with("http/1.1 200"));
    let (other, _) = web("other").await;
    let auth = site.features(1).authentication.clone();
    site.route(1, "shop", 1, "shop.example.com", other);
    site.features(1).authentication = auth;
    site.apply(&proxy).await;
    assert_eq!(fetch(port, &bearer).await.1, b"other");
    assert_eq!(asked.lock().unwrap().len(), 1, "the keys are kept");
}

#[tokio::test]
async fn a_login_sends_the_browser_to_the_provider() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (to, seen) = web("shop").await;
    let mut site = Site::new();
    site.http_listener(1, port, L4Protocol::Https, Some("a.example.com"));
    let cert = site.world.cert("a");
    site.world.terminate(1, vec![cert]);
    site.route(1, "shop", 1, "a.example.com", to);
    let credentials = site.world.login_credentials("hidden");
    site.features(1).authentication = Some(AuthenticationIr::Oidc(Box::new(OidcIr {
        issuer: "https://id.example.com".into(),
        endpoints: Some(OidcEndpointsIr {
            authorization: "https://id.example.com/authorize".into(),
            token: "https://id.example.com/token".into(),
            jwks: "https://id.example.com/keys".into(),
            end_session: None,
        }),
        ca_pem: None,
        client_id: "shop".into(),
        credentials,
        scopes: vec![],
        algorithms: vec![JwtAlgorithmIr::ES256],
        cookie_name: "session".into(),
        callback_path: "/oauth2/callback".into(),
        logout_path: "/oauth2/logout".into(),
        after_logout: None,
        session_seconds: 3600,
        claim_headers: vec![],
        forward_access_token: false,
    })));
    site.apply(&proxy).await;
    let mut tls = tls_connect(port, "a.example.com", client_config(None))
        .await
        .unwrap();
    let request = "GET / HTTP/1.1\r\nHost: a.example.com\r\nAccept: text/html\r\nSec-Fetch-Mode: navigate\r\nConnection: close\r\n\r\n";
    tls.write_all(request.as_bytes()).await.unwrap();
    let mut raw = String::new();
    let _ = tokio::time::timeout(Duration::from_secs(10), tls.read_to_string(&mut raw)).await;
    assert!(raw.contains("https://id.example.com/authorize?"), "{raw}");
    assert!(raw.contains("client_id=shop") && !raw.contains("hidden"));
    assert!(seen.lock().unwrap().is_empty());
}

#[tokio::test]
async fn passwords_an_external_service_and_sessions_from_a_snapshot() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (to, seen) = web("shop").await;
    let mut site = shop(port, to).await;
    // The password is "secret".
    let users = site
        .world
        .basic_users("bob:$apr1$abcdefgh$h9FWgUz3n9YxylKLlR5SQ/\n");
    site.features(1).authentication = Some(AuthenticationIr::Basic(BasicIr {
        users,
        realm: "Shop".into(),
        user_header: Some("x-user".into()),
        forward_credentials: false,
    }));
    site.features(1).session_affinity = Some(SessionAffinityIr {
        cookie_name: "stay".into(),
        key: Digest::sha256(b"key"),
        max_age_seconds: None,
        same_site: SameSiteIr::Lax,
    });
    site.apply(&proxy).await;
    let (head, _) = fetch(port, "GET / HTTP/1.1").await;
    assert!(head.starts_with("http/1.1 401") && head.contains("basic realm=\"shop\""));
    // bob:secret
    let bob = "GET / HTTP/1.1\r\nAuthorization: Basic Ym9iOnNlY3JldA==";
    let (head, _) = fetch(port, bob).await;
    assert!(head.starts_with("http/1.1 200") && head.contains("set-cookie: stay="));
    let request = seen.lock().unwrap().pop().unwrap();
    assert!(request.contains("x-user: bob") && !request.contains("authorization"));

    let (sso, asked) = web_with("", "x-user: jane\r\n").await;
    let endpoints = site.world.endpoints("sso", sso);
    site.features(1).authentication = Some(AuthenticationIr::External(Box::new(ExternalIr {
        target: HttpTargetIr::Service {
            endpoints,
            protocol: AppProtocolIr::Http1,
            tls: None,
        },
        path: "/check".into(),
        request_headers: vec![],
        response_headers: vec!["x-user".into()],
        sign_in: None,
        return_parameter: "rd".into(),
        timeout_ms: 5000,
    })));
    site.apply(&proxy).await;
    let (head, _) = fetch(port, "GET /a HTTP/1.1\r\nX-User: root").await;
    assert!(head.starts_with("http/1.1 200"), "{head}");
    assert!(asked.lock().unwrap()[0].starts_with("get /check "));
    let request = seen.lock().unwrap().pop().unwrap();
    assert!(request.contains("x-user: jane") && !request.contains("root"));
}

#[tokio::test]
async fn a_webhook_passes_only_with_a_signature_of_a_mounted_secret() {
    use aws_lc_rs::hmac;
    let mounted = std::env::temp_dir().join(format!("fastwaf-gw-hooks-{}", std::process::id()));
    std::fs::create_dir_all(mounted.join("hooks")).unwrap();
    std::fs::write(mounted.join("hooks/shop"), "s3cret").unwrap();
    let mut waf = fastwaf_gw_proxy::WafOptions::default();
    fastwaf_inspect::register(&mut waf.plugins);
    waf.config.webhooks.directory = Some(mounted.clone());
    let proxy = fastwaf_gw_proxy::Proxy::new(fastwaf_gw_proxy::ProxyOptions {
        bind_ip: LOCAL,
        waf,
        ..fastwaf_gw_proxy::ProxyOptions::default()
    });
    let port = free_port();
    let (to, seen) = web("shop").await;
    let mut site = shop(port, to).await;
    site.extensions.push(ExtensionIr {
        plugin: "webhooks".into(),
        version: 1,
        config: serde_json::json!({"endpoints": [{
            "name": "code", "paths": ["/hook"], "secret": "hooks", "keys": ["shop"],
            "signature": {"type": "header", "header": "x-signature", "prefix": "",
                "encoding": "hex", "hash": "sha256", "before": ""},
            "toleranceMs": 300_000, "block": true,
        }]}),
    });
    site.apply(&proxy).await;
    let (head, _) = fetch(port, "GET /hook HTTP/1.1").await;
    assert!(head.starts_with("http/1.1 401"), "{head}");
    assert!(seen.lock().unwrap().is_empty());
    let tag = hmac::sign(&hmac::Key::new(hmac::HMAC_SHA256, b"s3cret"), b"");
    let hex: String = tag.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    let (head, _) = fetch(port, &format!("GET /hook HTTP/1.1\r\nX-Signature: {hex}")).await;
    assert!(head.starts_with("http/1.1 200"), "{head}");
    let _ = std::fs::remove_dir_all(mounted);
}

#[tokio::test]
async fn the_cache_outlives_snapshots_but_not_a_change_of_its_routes() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (to, seen) = web_with("shop", "cache-control: max-age=600\r\n").await;
    let mut site = shop(port, to).await;
    let http = site.world.listener_mut(1).http.as_mut().unwrap();
    http.cache = Some(ListenerCacheIr {
        max_bytes: 1024 * 1024,
        max_entry_bytes: 1024,
        max_ttl_seconds: 600,
    });
    site.features(1).cache = Some(CacheRuleIr::default());
    site.apply(&proxy).await;
    let count = || seen.lock().unwrap().len();
    for _ in 0..3 {
        assert_eq!(fetch(port, "GET / HTTP/1.1").await.1, b"shop");
        site.apply(&proxy).await;
    }
    assert_eq!(count(), 1, "the same configuration keeps the responses");

    site.features(1).web_socket = Some(WebSocketIr::default());
    site.apply(&proxy).await;
    assert_eq!(fetch(port, "GET / HTTP/1.1").await.1, b"shop");
    assert_eq!(count(), 2, "the route changed");

    site.bound.clear();
    site.apply(&proxy).await;
    let (head, _) = fetch(port, "GET / HTTP/1.1").await;
    assert!(
        head.starts_with("http/1.1 503"),
        "no policy, no answer: {head}"
    );
}

#[tokio::test]
async fn long_websocket_messages_end_the_connection() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let l = TcpListener::bind((LOCAL, 0)).await.unwrap();
    let to = l.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut s, _) = l.accept().await.unwrap();
        let mut raw = Vec::new();
        let mut buf = [0; 4096];
        while !raw.ends_with(b"\r\n\r\n") {
            let n = s.read(&mut buf).await.unwrap();
            raw.extend_from_slice(&buf[..n]);
        }
        let head = String::from_utf8(raw).unwrap();
        let key = head
            .lines()
            .find_map(|l| {
                l.to_ascii_lowercase()
                    .starts_with("sec-websocket-key:")
                    .then(|| l[18..].trim().to_owned())
            })
            .unwrap();
        let hash = aws_lc_rs::digest::digest(
            &aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY,
            format!("{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11").as_bytes(),
        );
        use base64::Engine as _;
        let accept = base64::engine::general_purpose::STANDARD.encode(hash);
        let answer = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n"
        );
        s.write_all(answer.as_bytes()).await.unwrap();
        while let Ok(n) = s.read(&mut buf).await {
            if n == 0 {
                return;
            }
        }
    });
    let mut site = shop(port, to).await;
    site.features(1).web_socket = Some(WebSocketIr {
        max_frame_bytes: 125,
        max_message_bytes: 200,
    });
    site.apply(&proxy).await;
    let mut c = connect(port).await;
    c.write_all(b"GET / HTTP/1.1\r\nHost: shop.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: AAAAAAAAAAAAAAAAAAAAAA==\r\n\r\n").await.unwrap();
    assert_eq!(answer(&mut c).await.0, 101);
    // A masked binary frame that announces 126 bytes.
    c.write_all(&[0x82, 0xfe, 0, 126, 0, 0, 0, 0])
        .await
        .unwrap();
    let mut close = [0; 4];
    let read = tokio::time::timeout(Duration::from_secs(5), c.read_exact(&mut close));
    read.await.unwrap().unwrap();
    assert_eq!(
        (close[0], u16::from_be_bytes([close[2], close[3]])),
        (0x88, 1009)
    );
}

async fn http3(from: u8, port: u16, name: &str, client: Option<&str>) -> Result<Client, String> {
    let from = SocketAddr::from(([127, 0, 0, from], 0));
    let to = SocketAddr::new(LOCAL, port);
    let tls = client_config(client);
    let connecting = Client::connect(from, to, name, &tls);
    tokio::time::timeout(Duration::from_secs(10), connecting)
        .await
        .unwrap()
}

/// Two HTTPS listeners on a port, the first one with HTTP/3.
async fn http3_site(port: u16) -> Site {
    let (shop, _) = web("shop").await;
    let mut site = Site::new();
    for (id, host) in [(1, "a.example.com"), (2, "b.example.com")] {
        site.http_listener(id, port, L4Protocol::Https, Some(host));
        let cert = site.world.cert(&host[..1]);
        site.world.terminate(id, vec![cert]);
    }
    site.route(1, "shop", 1, "a.example.com", shop);
    http3_of(&mut site).max_connections = 3;
    site
}

fn http3_of(site: &mut Site) -> &mut Http3Ir {
    let http = site.world.listener_mut(1).http.as_mut().unwrap();
    http.http3.get_or_insert_default()
}

#[tokio::test]
async fn http3_follows_the_rules_of_its_listener() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let mut site = http3_site(port).await;
    site.world.listener_mut(1).limits.max_connections_per_source = 1;
    site.world.listener_mut(1).limits.deny_cidrs = vec!["127.0.0.9/32".parse().unwrap()];
    site.apply(&proxy).await;

    let mut tls = tls_connect(port, "a.example.com", client_config(None))
        .await
        .unwrap();
    let head = "GET / HTTP/1.1\r\nhost: a.example.com\r\nconnection: close\r\n\r\n";
    tls.write_all(head.as_bytes()).await.unwrap();
    let mut answer = String::new();
    let _ = tls.read_to_string(&mut answer).await;
    let offer = format!("alt-svc: h3=\":{port}\"; ma=86400");
    assert!(answer.contains(&offer), "{answer}");

    let mut c = http3(1, port, "a.example.com", None).await.unwrap();
    let (status, _, body) = c.get("https://a.example.com/").await.unwrap();
    assert_eq!((status, body.as_slice()), (200, b"shop".as_slice()));
    let attack = c.get(&format!("https://a.example.com{ATTACK}")).await;
    assert_eq!(attack.unwrap().0, 403);
    assert_eq!(c.get("https://b.example.com/").await.unwrap().0, 421);

    assert!(http3(1, port, "a.example.com", None).await.is_err());
    assert!(http3(2, port, "b.example.com", None).await.is_err());
    assert!(http3(9, port, "a.example.com", None).await.is_err());
    let m = &proxy.ctx.metrics;
    for result in ["source_full", "denied"] {
        assert_eq!(m.connections_value("l1", result), 1, "{result}");
    }
    assert_eq!(m.closed_value("l1", "sni"), 1);

    // Another certificate ends the connections made with the old one.
    let cert = site.world.cert("b");
    site.world.terminate(1, vec![cert]);
    site.apply(&proxy).await;
    let closed = tokio::time::timeout(Duration::from_secs(20), c.closed());
    closed.await.unwrap();
    eventually("the close", Duration::from_secs(5), || {
        proxy.ctx.conns.all().is_empty()
    })
    .await;

    // Without http3 the port is closed, and TCP goes on.
    let cert = site.world.cert("a");
    site.world.terminate(1, vec![cert]);
    site.world.listener_mut(1).http.as_mut().unwrap().http3 = None;
    site.apply(&proxy).await;
    assert!(http3(1, port, "a.example.com", None).await.is_err());
    tls_connect(port, "a.example.com", client_config(None))
        .await
        .unwrap();
}

#[tokio::test]
async fn http3_checks_client_certificates_and_ends_with_the_proxy() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let mut site = http3_site(port).await;
    let ca = site.world.client_ca("client-ca");
    let tls = site.world.listener_mut(1).tls.as_mut().unwrap();
    tls.client_ca = Some(ca);
    tls.client_auth = ClientAuth::Required;
    site.apply(&proxy).await;

    if let Ok(mut c) = http3(1, port, "a.example.com", None).await {
        assert!(c.get("https://a.example.com/").await.is_err());
    }
    let mut c = http3(1, port, "a.example.com", Some("client"))
        .await
        .unwrap();
    assert_eq!(c.get("https://a.example.com/").await.unwrap().0, 200);

    // The client of an open connection is checked against the new rules.
    let tls = site.world.listener_mut(1).tls.as_mut().unwrap();
    tls.client_sans = vec!["nobody.example.com".into()];
    site.apply(&proxy).await;
    let closed = tokio::time::timeout(Duration::from_secs(5), c.closed());
    closed.await.unwrap();
    if let Ok(mut c) = http3(1, port, "a.example.com", Some("client")).await {
        assert!(c.get("https://a.example.com/").await.is_err());
    }

    let tls = site.world.listener_mut(1).tls.as_mut().unwrap();
    tls.client_sans.clear();
    site.world.settings.drain.accept_grace_ms = 0;
    site.world.settings.drain.window_ms = 100;
    site.apply(&proxy).await;
    let mut c = http3(1, port, "a.example.com", Some("client"))
        .await
        .unwrap();
    assert_eq!(c.get("https://a.example.com/").await.unwrap().0, 200);
    proxy.shutdown().await;
    let closed = tokio::time::timeout(Duration::from_secs(5), c.closed());
    closed.await.unwrap();
}

#[tokio::test]
async fn a_watcher_sees_every_request_and_its_answer() {
    let (proxy, _) = start_proxy();
    let port = free_port();
    let (one, _) = web("one").await;
    shop(port, one).await.apply(&proxy).await;
    let mut watcher = proxy.ctx.http.live().watch().expect("a watcher");

    let mut c = connect(port).await;
    assert_eq!(ask(&mut c, "shop.example.com", "/a?token=s").await.0, 200);
    assert_eq!(ask(&mut c, "other.example.com", "/b?token=s").await.0, 404);
    let mut attacker = connect(port).await;
    assert_eq!(ask(&mut attacker, "shop.example.com", ATTACK).await.0, 403);
    let mut broken = connect(port).await;
    broken
        .write_all(b"GET / HTTP/1.1\r\nHost : shop.example.com\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(answer(&mut broken).await.0, 400);

    let mut seen = Vec::new();
    while seen.len() < 5 {
        let next = tokio::time::timeout(Duration::from_secs(5), watcher.next());
        match next.await.expect("an event in time").expect("open") {
            fastwaf_dataplane::live::Received::Event(e) => seen.push(e),
            fastwaf_dataplane::live::Received::Gap(n) => panic!("{n} events lost"),
        }
    }
    let find = |kind: &str, path: &str| {
        let mut found = seen.iter().filter(|e| e.kind == kind && e.path == path);
        let e = found
            .next()
            .unwrap_or_else(|| panic!("{kind} {path}: {seen:?}"));
        assert!(found.next().is_none(), "twice: {kind} {path}");
        e
    };
    let request = find("request", "/a");
    let response = find("response", "/a");
    assert_eq!((request.action, response.action), ("allow", "allow"));
    assert_eq!(response.status, Some(200));
    assert!(request.request_id.is_some());
    assert_eq!(request.request_id, response.request_id);
    assert_eq!(request.binding, response.binding);

    let unrouted = find("response", "/b");
    assert_eq!((unrouted.action, unrouted.status), ("block", Some(404)));
    assert_eq!(unrouted.reason, "no_route");
    assert_eq!(unrouted.host, "other.example.com");

    let blocked = find("request", "/orders");
    assert_eq!((blocked.action, blocked.status), ("block", Some(403)));

    let malformed = find("response", "");
    assert_eq!((malformed.action, malformed.status), ("block", Some(400)));
    assert_eq!(malformed.reason, "white space before the colon");
    assert_eq!(malformed.client_ip, Some(LOCAL));
}

#[tokio::test]
async fn requests_over_tls_carry_the_fingerprint_of_the_client() {
    let mut found = Vec::new();
    // A port of its own hands the socket to the handshake; a shared one is peeked first.
    for shared in [false, true] {
        let (proxy, _) = start_proxy();
        let port = free_port();
        let (shop, _) = web("shop").await;
        let mut site = Site::new();
        site.http_listener(1, port, L4Protocol::Https, Some("a.example.com"));
        let cert = site.world.cert("a");
        site.world.terminate(1, vec![cert]);
        if shared {
            site.http_listener(2, port, L4Protocol::Https, Some("b.example.com"));
            let cert = site.world.cert("b");
            site.world.terminate(2, vec![cert]);
        }
        site.route(1, "shop", 1, "a.example.com", shop);
        site.apply(&proxy).await;
        let mut watcher = proxy.ctx.http.live().watch().expect("a watcher");
        let mut tls = tls_connect(port, "a.example.com", client_config(None))
            .await
            .unwrap();
        assert_eq!(ask(&mut tls, "a.example.com", "/").await.0, 200);
        loop {
            let next = tokio::time::timeout(Duration::from_secs(5), watcher.next());
            if let fastwaf_dataplane::live::Received::Event(e) =
                next.await.expect("an event in time").expect("open")
                && e.kind == "request"
            {
                found.push(e.ja4.expect("a fingerprint").to_string());
                break;
            }
        }
    }
    assert!(found[0].starts_with("t13d"), "{found:?}");
    assert_eq!(found[0], found[1]);
}
