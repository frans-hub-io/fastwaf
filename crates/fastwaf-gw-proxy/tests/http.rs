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
use fastwaf_ir::{
    BindingTableIr, PolicyIr, RouteBindingIr, SettingsIr, TestModeIr, UnmappedAction,
    UnmappedBindingIr, to_canonical_vec,
};
use fastwaf_snapshot::{Manifest, ObjectKind};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ATTACK: &str = "/orders?id=1%27%20OR%20%271%27%3D%271";

/// An HTTP/1.1 backend that answers with its name and records the request heads.
async fn web(name: &'static str) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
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
                    "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{name}",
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
}

impl Site {
    fn new() -> Self {
        Site {
            world: World::new(),
            broken: false,
            bound: Vec::new(),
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
        let policy = PolicyIr::with_defaults(if self.broken {
            Digest::from_bytes([7; 32])
        } else {
            rules
        });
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
    assert_eq!(audit_count(&log, "l4_refused"), 1);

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
