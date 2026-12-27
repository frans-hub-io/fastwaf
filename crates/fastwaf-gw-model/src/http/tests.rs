use std::collections::HashMap;
use std::sync::Arc;

use fastwaf_core::SnapshotError;
use fastwaf_ir::*;

use super::*;
use crate::SnapshotBuilder;
use crate::apply::build_gateway_snapshot;
use crate::ir::*;

pub(crate) struct Parts {
    pub manifest: Manifest,
    pub objects: HashMap<Digest, Arc<[u8]>>,
    pub settings: GwSettingsIr,
    pub topology: GwTopologyIr,
}

fn waf_part(b: &mut SnapshotBuilder) -> WafRefIr {
    let mut add = |kind, bytes: Vec<u8>| b.add_waf(kind, bytes.into(), None).unwrap();
    let rules = RuleSet {
        name: "crs".into(),
        version: "0".into(),
        rules: vec![],
    };
    let rules = add(ObjectKind::Ruleset, to_canonical_vec(&rules).unwrap());
    let policy = PolicyIr::with_defaults(rules);
    let policy = add(ObjectKind::Policy, to_canonical_vec(&policy).unwrap());
    let bindings = BindingTableIr {
        routes: vec![RouteBindingIr {
            kind: RouteKindIr::Http.binding_kind().unwrap(),
            namespace: "shop".into(),
            name: "orders".into(),
            rule: Some(1),
            policy,
        }],
        glue: vec![],
        unmapped: UnmappedBindingIr {
            action: UnmappedAction::Baseline,
            policy: None,
        },
    };
    let settings = SettingsIr {
        unmapped_action: UnmappedAction::Baseline,
        baseline_policy: policy,
        allow_sample_permille: 0,
        test_mode: TestModeIr::default(),
        runtime: None,
    };
    WafRefIr {
        settings: add(ObjectKind::Settings, to_canonical_vec(&settings).unwrap()),
        bindings: add(ObjectKind::Bindings, to_canonical_vec(&bindings).unwrap()),
    }
}

fn listener(id: u32, port: u16, protocol: L4Protocol, hostname: Option<&str>) -> ListenerIr {
    ListenerIr {
        id: ListenerId(id),
        name: format!("l{id}"),
        port,
        protocol,
        hostname: hostname.map(str::to_owned),
        tls: (protocol == L4Protocol::Tls).then(|| ListenerTlsIr {
            mode: TlsMode::Passthrough,
            certificates: vec![],
            client_ca: None,
            client_sans: vec![],
            client_auth: ClientAuth::None,
        }),
        mode: ListenerMode::Enforce,
        override_until: None,
        limits: ListenerLimitsIr::default(),
        http: protocol.is_http().then(HttpListenerIr::default),
    }
}

fn prefix(value: &str) -> HttpMatchIr {
    HttpMatchIr {
        path: HttpPathIr::Prefix {
            value: value.into(),
        },
        method: None,
        headers: vec![],
        query: vec![],
    }
}

fn rule(index: u32, action: HttpActionIr) -> HttpRuleIr {
    HttpRuleIr {
        index,
        name: None,
        matches: vec![prefix("/")],
        request_headers: None,
        response_headers: None,
        rewrite: None,
        timeouts: RuleTimeoutsIr::default(),
        connect_retries: None,
        features: None,
        action,
    }
}

/// An HTTP listener with one route: rule 0 refuses, rule 1 forwards.
pub(crate) fn built(mutate: impl FnOnce(&mut GwTopologyIr, &mut GwSettingsIr)) -> Parts {
    let mut b = SnapshotBuilder::new();
    let mut settings = GwSettingsIr::new(GatewayRefIr {
        namespace: "shop".into(),
        name: "edge".into(),
        uid: "u".into(),
        generation: 1,
    });
    settings.waf = Some(waf_part(&mut b));
    let endpoints = b
        .add(
            ObjectKind::GwEndpoints,
            &EndpointsIr {
                service: NsNameIr {
                    namespace: "shop".into(),
                    name: "orders".into(),
                },
                port: 80,
                addresses: vec!["198.51.100.10:80".parse().unwrap()],
            },
        )
        .unwrap();
    let mut topology = GwTopologyIr {
        listeners: vec![listener(1, 80, L4Protocol::Http, None)],
        routes: vec![],
        http_routes: vec![HttpRouteIr {
            id: RouteId(1),
            kind: RouteKindIr::Http,
            namespace: "shop".into(),
            name: "orders".into(),
            attachments: vec![HttpAttachmentIr {
                listener: ListenerId(1),
                hostnames: vec!["shop.example.com".into()],
            }],
            rules: vec![
                rule(
                    0,
                    HttpActionIr::Refuse {
                        reason: RefuseReason::Unsupported,
                    },
                ),
                rule(
                    1,
                    HttpActionIr::Forward {
                        backends: vec![
                            HttpBackendIr {
                                weight: 1,
                                target: HttpTargetIr::Service {
                                    endpoints,
                                    protocol: AppProtocolIr::Http1,
                                    tls: None,
                                },
                            },
                            HttpBackendIr {
                                weight: 1,
                                target: HttpTargetIr::Invalid,
                            },
                        ],
                    },
                ),
            ],
        }],
    };
    mutate(&mut topology, &mut settings);
    let s = b.add(ObjectKind::GwSettings, &settings).unwrap();
    let t = b.add(ObjectKind::GwTopology, &topology).unwrap();
    let (manifest, objects) = b.seal(s, t, 1, 1, "test").unwrap();
    Parts {
        manifest,
        objects,
        settings,
        topology,
    }
}

fn problems(p: &Parts) -> Vec<String> {
    match validate(&p.manifest, &p.settings, &p.topology) {
        Ok(()) => vec![],
        Err(SnapshotError::Compile { diagnostics, .. }) => {
            diagnostics.into_iter().map(|d| d.message).collect()
        }
        Err(e) => panic!("{e}"),
    }
}

fn expect(p: &Parts, expect: &[&str]) {
    let got = problems(p);
    for e in expect {
        assert!(got.iter().any(|m| m.contains(e)), "missing {e:?}: {got:?}");
    }
    assert_eq!(got.len(), expect.len(), "{got:?}");
}

#[test]
fn an_http_gateway_is_applied_with_its_waf_part() {
    let p = built(|_, _| {});
    assert_eq!(problems(&p), Vec::<String>::new());
    let snap = build_gateway_snapshot(&p.manifest, &p.objects, &Default::default(), None).unwrap();
    assert_eq!(snap.http_routes, p.topology.http_routes);
    assert_eq!(snap.http_endpoints.len(), 1);
    assert_eq!(snap.waf.unwrap().bindings, p.settings.waf.unwrap().bindings);
}

#[test]
fn http_without_a_waf_part_is_refused() {
    let p = built(|_, s| s.waf = None);
    expect(&p, &["Http without a WAF part", "object sha256:"]);
    assert!(build_gateway_snapshot(&p.manifest, &p.objects, &Default::default(), None).is_err());
    let p = built(|t, s| {
        s.waf.as_mut().unwrap().bindings = s.waf.unwrap().settings;
        t.http_routes.clear();
    });
    expect(&p, &["is Settings, expected Bindings"]);
}

#[test]
fn port_sharing_by_protocol_and_hostname() {
    let share = |list: Vec<ListenerIr>| {
        built(|t, _| {
            t.http_routes.clear();
            t.listeners = list;
        })
    };
    let http = |id, h| listener(id, 80, L4Protocol::Http, h);
    let tls = |id, h| listener(id, 80, L4Protocol::Tls, h);
    expect(
        &share(vec![http(1, Some("a.example.com")), http(2, None)]),
        &[],
    );
    expect(
        &share(vec![http(1, None), http(2, None)]),
        &["hostname (none) used twice"],
    );
    expect(
        &share(vec![
            http(1, Some("a.example.com")),
            tls(2, Some("b.example.com")),
        ]),
        &["tcp port 80 used twice"],
    );
    let mut https = listener(1, 80, L4Protocol::Https, Some("a.example.com"));
    expect(
        &share(vec![https.clone(), tls(2, Some("*.example.com"))]),
        &["HTTPS without tls"],
    );
    https.tls = tls(1, None).tls;
    expect(
        &share(vec![https, tls(2, Some("a.example.com"))]),
        &[
            "HTTPS without termination",
            "hostname a.example.com used twice",
        ],
    );
}

#[test]
fn a_name_of_an_https_listener_is_not_passed_through() {
    let p = built(|t, _| t.http_routes.clear());
    let mut snap =
        build_gateway_snapshot(&p.manifest, &p.objects, &Default::default(), None).unwrap();
    let compiled = |ir| crate::CompiledListener {
        ir,
        tls: None,
        client_verifier: None,
    };
    snap.listeners = vec![
        compiled(listener(1, 443, L4Protocol::Https, Some("a.example.com"))),
        compiled(listener(2, 443, L4Protocol::Tls, Some("*.example.com"))),
        compiled(listener(3, 80, L4Protocol::Http, Some("*.example.com"))),
        compiled(listener(4, 80, L4Protocol::Http, None)),
    ];
    let id = |l: Option<&crate::CompiledListener>| l.map(|l| l.ir.id.0);
    let tls = |p, sni| id(snap.listener_for(443, p, Some(sni)));
    assert_eq!(tls(L4Protocol::Tls, "a.example.com"), None);
    assert_eq!(tls(L4Protocol::Https, "a.example.com"), Some(1));
    assert_eq!(tls(L4Protocol::Tls, "b.example.com"), Some(2));
    assert_eq!(
        id(snap.tls_listener_for(443, Some("a.example.com"))),
        Some(1)
    );
    assert_eq!(id(snap.http_listener_for(80, "x.example.com")), Some(3));
    assert_eq!(id(snap.http_listener_for(80, "example.net")), Some(4));
    assert_eq!(id(snap.http_listener_for(8080, "example.net")), None);
}

#[test]
fn route_rules_are_checked() {
    let p = built(|t, _| {
        let r = &mut t.http_routes[0];
        r.rules[1].matches[0].headers = vec![ValueMatchIr {
            name: "X-Env".into(),
            value: None,
        }];
        r.rules[1].request_headers = Some(HeaderChangesIr {
            set: vec![HeaderIr {
                name: "x-a".into(),
                value: "a\r\nb".into(),
            }],
            add: vec![],
            remove: vec!["content-length".into(), "x-a".into()],
        });
        r.rules[1].timeouts = RuleTimeoutsIr {
            request_ms: Some(10),
            backend_request_ms: Some(20),
        };
        r.rules[0].matches[0].path = HttpPathIr::Exact {
            value: "/a/../b".into(),
        };
        r.rules[0].action = HttpActionIr::Redirect {
            redirect: RedirectIr {
                scheme: Some(SchemeIr::Https),
                hostname: Some("*.example.com".into()),
                path: Some(PathChangeIr::Prefix { value: "/b".into() }),
                port: None,
                status: 200,
            },
        };
    });
    expect(
        &p,
        &[
            "match 0: header \"X-Env\"",
            "a name without a value",
            "value that cannot be sent",
            "content-length belongs to the proxy",
            "x-a is changed twice",
            "backendRequest above request",
            "path \"/a/../b\"",
            "hostname \"*.example.com\"",
            "without a prefix match",
            "redirect status 200",
        ],
    );
}

#[test]
fn attachments_are_checked() {
    let p = built(|t, _| {
        t.listeners[0].hostname = Some("*.example.com".into());
        t.listeners.push(listener(2, 9000, L4Protocol::Tcp, None));
        let mut grpc = t.http_routes[0].clone();
        grpc.id = RouteId(2);
        grpc.kind = RouteKindIr::Grpc;
        grpc.rules.clear();
        grpc.attachments = vec![
            HttpAttachmentIr {
                listener: ListenerId(1),
                hostnames: vec!["*.example.com".into(), "example.net".into()],
            },
            HttpAttachmentIr {
                listener: ListenerId(2),
                hostnames: vec![],
            },
        ];
        t.http_routes.push(grpc);
    });
    expect(
        &p,
        &[
            "hostname example.net outside listener 1",
            "on Tcp listener 2",
            "shares a hostname of listener 1 with Http route 1",
        ],
    );
}

#[test]
fn listener_settings_are_checked() {
    assert!(HttpListenerIr::default().problems().is_empty());
    let mut l = HttpListenerIr::default();
    l.timeouts.request_header_ms = 0;
    l.http2.stream_window_bytes = 1;
    l.client_address = ClientAddressIr {
        proxy_protocol: true,
        trusted_proxies: vec![],
        header: Some(ClientAddressHeader::Custom {
            name: "Host".into(),
        }),
        trusted_hops: 1,
    };
    assert_eq!(l.problems().len(), 5, "{:?}", l.problems());
    l = HttpListenerIr::default();
    l.client_address = ClientAddressIr {
        trusted_proxies: vec!["0.0.0.0/0".parse().unwrap()],
        header: Some(ClientAddressHeader::XForwardedFor),
        ..ClientAddressIr::default()
    };
    assert_eq!(l.problems().len(), 1, "{:?}", l.problems());
}

#[test]
fn hostname_patterns_intersect() {
    for (a, b, want) in [
        ("*.example.com", "a.b.example.com", true),
        ("*.example.com", "example.com", false),
        ("*.example.com", "*.a.example.com", true),
        ("*.example.com", "*.example.net", false),
        ("a.example.com", "a.example.com", true),
        ("*.ample.com", "*.example.com", false),
    ] {
        assert_eq!(hosts_intersect(Some(a), Some(b)), want, "{a} {b}");
        assert_eq!(hosts_intersect(Some(b), Some(a)), want, "{b} {a}");
    }
    assert!(hosts_intersect(None, Some("a.example.com")));
}

fn with_features(features: RuleFeaturesIr) -> Parts {
    built(|t, _| t.http_routes[0].rules[1].features = Some(Box::new(features)))
}

#[test]
fn absent_features_are_not_written() {
    let p = built(|_, _| {});
    let text = serde_json::to_string(&p.topology).unwrap();
    for name in ["features", "cache", "http3", "webSocketOverHttp2"] {
        assert!(!text.contains(name), "{name} in {text}");
    }
}

#[test]
fn features_of_a_rule_are_checked() {
    let cors = CorsIr {
        allow_origins: vec!["https://*.example.com".into(), "http://a.example:81".into()],
        allow_credentials: true,
        allow_methods: vec!["*".into()],
        allow_headers: vec!["X-One".into()],
        expose_headers: vec![],
        max_age: 5,
    };
    let jwt = JwtIr {
        issuers: vec![JwtIssuerIr {
            issuer: "https://id.example.com".into(),
            audiences: vec!["shop".into()],
            algorithms: vec![JwtAlgorithmIr::RS256, JwtAlgorithmIr::EdDSA],
            keys: JwtKeysIr::Remote {
                url: "https://id.example.com/keys".into(),
                ca_pem: None,
            },
            clock_skew_seconds: 60,
        }],
        sources: vec![TokenSourceIr::Bearer],
        optional: false,
        claim_headers: vec![ClaimHeaderIr {
            claim: "sub".into(),
            header: "x-user".into(),
        }],
        forward_token: false,
    };
    let mirror = MirrorIr {
        target: HttpTargetIr::Invalid,
        numerator: 5,
        denominator: 100,
    };
    let good = RuleFeaturesIr {
        cors: Some(cors.clone()),
        mirrors: vec![mirror.clone()],
        web_socket: Some(WebSocketIr::default()),
        compression: Some(CompressionIr {
            encodings: vec![ContentCodingIr::Brotli, ContentCodingIr::Gzip],
            types: vec!["text/*".into()],
            min_bytes: 1024,
            sensitive: false,
        }),
        cache: Some(CacheRuleIr {
            key_headers: vec!["accept-language".into()],
            ignore_headers: vec!["user-agent".into()],
        }),
        authentication: Some(AuthenticationIr::Jwt(jwt.clone())),
        session_affinity: Some(SessionAffinityIr {
            cookie_name: "stay".into(),
            key: Digest::sha256(b"key"),
            max_age_seconds: None,
            same_site: SameSiteIr::Lax,
        }),
    };
    let p = with_features(good.clone());
    assert_eq!(problems(&p), Vec::<String>::new());
    let text = serde_json::to_string(&good).unwrap();
    assert!(
        text.contains(r#""authentication":{"type":"JWT","issuers""#),
        "{text}"
    );
    assert_eq!(serde_json::from_str::<RuleFeaturesIr>(&text).unwrap(), good);

    let mut bad = good;
    let c = bad.cors.as_mut().unwrap();
    c.allow_origins = vec!["*".into(), "https://a.example".into()];
    c.allow_methods.push("GET".into());
    c.max_age = 0;
    bad.mirrors[0].numerator = 101;
    bad.mirrors[0].target = HttpTargetIr::Service {
        endpoints: Digest::sha256(b"other"),
        protocol: AppProtocolIr::Http1,
        tls: None,
    };
    bad.web_socket.as_mut().unwrap().max_message_bytes = 1000;
    bad.compression.as_mut().unwrap().encodings = vec![];
    bad.cache.as_mut().unwrap().ignore_headers = vec!["accept-language".into()];
    let mut jwt = jwt;
    jwt.issuers[0].keys = JwtKeysIr::Remote {
        url: "http://id.example.com/keys".into(),
        ca_pem: None,
    };
    jwt.sources.clear();
    jwt.claim_headers[0].header = "host".into();
    bad.authentication = Some(AuthenticationIr::Jwt(jwt));
    let affinity = bad.session_affinity.as_mut().unwrap();
    affinity.cookie_name = "a;b".into();
    affinity.max_age_seconds = Some(0);
    expect(
        &with_features(bad),
        &[
            "cors.allowOrigins",
            "cors.allowMethods",
            "cors.maxAge",
            "mirror 101 of 100",
            "mirror 0: ",
            "webSocket",
            "compression.encodings",
            "cache.keyHeaders",
            "jwt issuer",
            "jwt.sources",
            "claimHeaders",
            "sessionAffinity.cookieName",
            "sessionAffinity.maxAgeSeconds",
        ],
    );
}

#[test]
fn passwords_and_external_services_are_checked() {
    let features = |a: AuthenticationIr| RuleFeaturesIr {
        authentication: Some(a),
        ..RuleFeaturesIr::default()
    };
    let basic = BasicIr {
        users: Digest::sha256(b"other"),
        realm: "a\"b".into(),
        user_header: Some("authorization".into()),
        forward_credentials: false,
    };
    expect(
        &with_features(features(AuthenticationIr::Basic(basic))),
        &[
            "basic.realm",
            "basic.userHeader",
            "not a listed GW_BASIC_USERS",
        ],
    );
    let external = ExternalIr {
        target: HttpTargetIr::Invalid,
        path: "/auth#x".into(),
        request_headers: vec!["host".into()],
        response_headers: vec!["x-user".into(), "x-user".into()],
        sign_in: Some("/\\evil.example".into()),
        return_parameter: "a b".into(),
        timeout_ms: 0,
    };
    expect(
        &with_features(features(AuthenticationIr::External(Box::new(external)))),
        &[
            "external.path",
            "external.requestHeaders",
            "external.responseHeaders",
            "external.signInUrl",
            "external.returnParameter",
            "external.timeoutMs",
            "external authentication: no service",
        ],
    );
    let users = BasicUsersIr {
        salt: "s".into(),
        file: "hidden".into(),
    };
    assert!(!format!("{users:?}").contains("hidden"));
}

#[test]
fn a_login_needs_its_paths_and_a_secret() {
    let oidc = OidcIr {
        issuer: "https://id.example.com".into(),
        endpoints: None,
        ca_pem: None,
        client_id: "shop".into(),
        credentials: Digest::sha256(b"other"),
        scopes: vec!["email".into()],
        algorithms: vec![JwtAlgorithmIr::RS256],
        cookie_name: "session".into(),
        callback_path: "/oauth2/callback".into(),
        logout_path: "/oauth2/logout".into(),
        after_logout: None,
        session_seconds: 28_800,
        claim_headers: vec![],
        forward_access_token: false,
    };
    let features = |oidc: OidcIr| RuleFeaturesIr {
        authentication: Some(AuthenticationIr::Oidc(Box::new(oidc))),
        ..RuleFeaturesIr::default()
    };
    expect(
        &with_features(features(oidc.clone())),
        &["not a listed GW_OIDC_CREDENTIALS"],
    );
    let p = built(|t, _| {
        let rule = &mut t.http_routes[0].rules[1];
        rule.matches = vec![prefix("/oauth2/callback"), prefix("/shop")];
        rule.features = Some(Box::new(features(OidcIr {
            issuer: "http://id.example.com".into(),
            ..oidc
        })));
    });
    expect(
        &p,
        &[
            "not a listed GW_OIDC_CREDENTIALS",
            "no match for /oauth2/logout",
            "not an https URL",
        ],
    );
    let secret = OidcCredentialsIr {
        salt: "s".into(),
        client_secret: "hidden".into(),
        cookie_keys: vec!["hidden".into()],
    };
    assert!(!format!("{secret:?}").contains("hidden"));
}

#[test]
fn listener_features_are_checked() {
    let p = built(|t, _| {
        let http = t.listeners[0].http.as_mut().unwrap();
        http.cache = Some(ListenerCacheIr::default());
        http.web_socket_over_http2 = true;
    });
    assert_eq!(problems(&p), Vec::<String>::new());
    let p = built(|t, _| {
        let http = t.listeners[0].http.as_mut().unwrap();
        http.cache = Some(ListenerCacheIr {
            max_bytes: 10,
            max_entry_bytes: 11,
            max_ttl_seconds: 0,
        });
        http.http3 = Some(Http3Ir {
            max_connections: 0,
            ..Http3Ir::default()
        });
        t.listeners.push(listener(2, 80, L4Protocol::Udp, None));
    });
    expect(
        &p,
        &[
            "http.cache.maxEntryBytes",
            "http.cache.maxTtlSeconds",
            "http.http3.maxConnections",
            "http3 on a Http listener",
            "UDP port of listener 2",
        ],
    );
}
