use std::collections::BTreeMap;

use super::*;
use crate::config::ClientIpRule;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn headers(pairs: &[(&str, &str)]) -> HeaderList {
    let mut h = HeaderList::new();
    for (k, v) in pairs {
        h.push(k.as_bytes().to_vec(), v.as_bytes().to_vec());
    }
    h
}

fn resolver(rule: ClientIpRule) -> ClientIpResolver {
    ClientIpResolver::from_config(&ClientIpConfig {
        default: rule,
        ..ClientIpConfig::default()
    })
}

fn trusted(cidrs: &[&str]) -> ClientIpRule {
    ClientIpRule {
        trusted_proxies: cidrs.iter().map(|c| (*c).to_owned()).collect(),
        ..ClientIpRule::default()
    }
}

fn run(
    r: &ClientIpResolver,
    peer_kind: PeerKind,
    peer: &str,
    pairs: &[(&str, &str)],
) -> (IpAddr, String, bool) {
    let res = r.resolve(
        GatewayKind::EnvoyGateway,
        peer_kind,
        Some(ip(peer)),
        &headers(pairs),
    );
    (
        res.ip.unwrap(),
        res.source.unwrap().to_string(),
        res.shared_peer,
    )
}

#[test]
fn default_trusts_only_the_peer() {
    let r = resolver(ClientIpRule::default());
    // Envoy appended the peer; the client wrote the first entry.
    let got = run(
        &r,
        PeerKind::Envoy,
        "203.0.113.50",
        &[("x-forwarded-for", "198.51.100.1, 203.0.113.50")],
    );
    assert_eq!(got, (ip("203.0.113.50"), "peer".into(), false));
    let got = run(
        &r,
        PeerKind::Envoy,
        "10.0.0.5",
        &[("x-forwarded-for", "10.0.0.5")],
    );
    assert_eq!(
        got,
        (ip("10.0.0.5"), "peer".into(), false),
        "in-cluster caller"
    );
    let none = r.resolve(
        GatewayKind::Traefik,
        PeerKind::ForwardAuth,
        None,
        &headers(&[]),
    );
    assert_eq!(none.ip, None);
    assert_eq!(none.source, None);
}

#[test]
fn shared_peer_signal() {
    let r = resolver(ClientIpRule::default());
    let behind_lb = run(
        &r,
        PeerKind::Envoy,
        "10.0.0.5",
        &[("x-forwarded-for", "203.0.113.9, 10.0.0.5")],
    );
    assert_eq!(behind_lb, (ip("10.0.0.5"), "peer".into(), true));
    let cdn = run(
        &r,
        PeerKind::ForwardAuth,
        "100.64.1.1",
        &[
            ("x-forwarded-for", "100.64.1.1"),
            ("cf-connecting-ip", "203.0.113.9"),
        ],
    );
    assert!(cdn.2, "CGNAT peer with a CDN header");
    let public = run(
        &r,
        PeerKind::Envoy,
        "203.0.113.50",
        &[("x-forwarded-for", "198.51.100.1, 203.0.113.50")],
    );
    assert!(!public.2, "a public peer is a real client");
    let v6 = run(
        &r,
        PeerKind::Envoy,
        "fd00::1",
        &[("forwarded", "for=203.0.113.9")],
    );
    assert!(v6.2);
    let lb = resolver(trusted(&["10.0.0.0/8"]));
    let resolved = run(
        &lb,
        PeerKind::Envoy,
        "10.0.0.5",
        &[("x-forwarded-for", "203.0.113.9, 10.0.0.5")],
    );
    assert_eq!(resolved, (ip("203.0.113.9"), "xff[1]".into(), false));
}

#[test]
fn trusted_proxies_walk_right_to_left() {
    let r = resolver(trusted(&["198.51.100.0/24", "10.0.0.0/8"]));
    let got = run(
        &r,
        PeerKind::Envoy,
        "10.1.1.1",
        &[("x-forwarded-for", "203.0.113.7, 198.51.100.20, 10.1.1.1")],
    );
    assert_eq!(got, (ip("203.0.113.7"), "xff[2]".into(), false));
    // The gateway did not append the peer (forward-auth): same result.
    let got = run(
        &r,
        PeerKind::ForwardAuth,
        "10.1.1.1",
        &[("x-forwarded-for", "203.0.113.7, 198.51.100.20")],
    );
    assert_eq!(got.0, ip("203.0.113.7"));
    // Every hop trusted: the leftmost.
    let got = run(
        &r,
        PeerKind::Envoy,
        "10.1.1.1",
        &[("x-forwarded-for", "198.51.100.3, 10.1.1.1")],
    );
    assert_eq!(got, (ip("198.51.100.3"), "xff[1]".into(), false));
    // Several header lines join in order.
    let got = run(
        &r,
        PeerKind::Envoy,
        "10.1.1.1",
        &[
            ("x-forwarded-for", "203.0.113.7"),
            ("x-forwarded-for", "198.51.100.20, 10.1.1.1"),
        ],
    );
    assert_eq!(got.0, ip("203.0.113.7"));
}

#[test]
fn spoofed_forwarded_for_is_ignored_unless_the_hop_is_trusted() {
    let r = resolver(trusted(&["198.51.100.0/24"]));
    // The client claims to be a trusted proxy address; the load balancer appended the real
    // client, Envoy appended the load balancer.
    let got = run(
        &r,
        PeerKind::Envoy,
        "198.51.100.10",
        &[(
            "x-forwarded-for",
            "198.51.100.1, 203.0.113.9, 198.51.100.10",
        )],
    );
    assert_eq!(got, (ip("203.0.113.9"), "xff[1]".into(), false));
    // A client connecting directly cannot inject anything.
    let got = run(
        &r,
        PeerKind::Envoy,
        "203.0.113.9",
        &[("x-forwarded-for", "198.51.100.1, 203.0.113.9")],
    );
    assert_eq!(got, (ip("203.0.113.9"), "peer".into(), false));
    // Forward-auth: Traefik writes one entry; a spoofed chain never arrives, and a forged
    // Forwarded header is not read with the default header.
    let got = run(
        &r,
        PeerKind::ForwardAuth,
        "203.0.113.9",
        &[
            ("x-forwarded-for", "203.0.113.9"),
            ("forwarded", "for=198.51.100.1"),
        ],
    );
    assert_eq!(got, (ip("203.0.113.9"), "peer".into(), false));
}

#[test]
fn trusted_hops_by_position() {
    let one = resolver(ClientIpRule {
        trusted_hops: 1,
        ..ClientIpRule::default()
    });
    let got = run(
        &one,
        PeerKind::Envoy,
        "10.0.0.5",
        &[("x-forwarded-for", "198.51.100.66, 203.0.113.7, 10.0.0.5")],
    );
    assert_eq!(got, (ip("203.0.113.7"), "xff[1]".into(), false));
    let two = resolver(ClientIpRule {
        trusted_hops: 2,
        ..ClientIpRule::default()
    });
    let got = run(
        &two,
        PeerKind::Envoy,
        "10.0.0.5",
        &[("x-forwarded-for", "198.51.100.66, 203.0.113.7, 10.0.0.5")],
    );
    assert_eq!(
        got.0,
        ip("198.51.100.66"),
        "trust by count believes the entry"
    );
    let both = resolver(ClientIpRule {
        trusted_hops: 2,
        ..trusted(&["10.0.0.0/8"])
    });
    let got = run(
        &both,
        PeerKind::Envoy,
        "10.0.0.5",
        &[("x-forwarded-for", "198.51.100.66, 203.0.113.7, 10.0.0.5")],
    );
    assert_eq!(got.0, ip("203.0.113.7"), "a hop must match the CIDRs too");
}

#[test]
fn gateway_resolution_is_used_as_is() {
    let r = resolver(trusted(&["10.0.0.0/8"]));
    // Envoy with numTrustedHops: 1 rewrote source.address to the client and appended the
    // load balancer to X-Forwarded-For.
    let got = run(
        &r,
        PeerKind::Envoy,
        "203.0.113.9",
        &[("x-forwarded-for", "198.51.100.66, 203.0.113.9, 10.0.0.5")],
    );
    assert_eq!(got, (ip("203.0.113.9"), "gateway".into(), false));
    // A loopback peer: Envoy appended its host address instead of 127.0.0.1.
    let got = run(
        &r,
        PeerKind::Envoy,
        "127.0.0.1",
        &[("x-forwarded-for", "203.0.113.9,172.17.0.2")],
    );
    assert_eq!(got, (ip("127.0.0.1"), "peer".into(), true));
    let lo = resolver(trusted(&["127.0.0.0/8"]));
    let got = run(
        &lo,
        PeerKind::Envoy,
        "127.0.0.1",
        &[("x-forwarded-for", "198.51.100.1, 203.0.113.9,172.17.0.2")],
    );
    assert_eq!(got, (ip("203.0.113.9"), "xff[1]".into(), false));
    // The same headers on a forward-auth call are a chain.
    let got = run(
        &r,
        PeerKind::ForwardAuth,
        "10.0.0.5",
        &[("x-forwarded-for", "198.51.100.66, 203.0.113.9, 10.0.0.5")],
    );
    assert_eq!(got, (ip("203.0.113.9"), "xff[1]".into(), false));
}

#[test]
fn unparseable_entries_stop_the_walk() {
    let r = resolver(trusted(&["10.0.0.0/8"]));
    for chain in [
        "203.0.113.7, unknown, 10.0.0.5",
        "203.0.113.7, , x, 10.0.0.5",
    ] {
        let got = run(
            &r,
            PeerKind::Envoy,
            "10.0.0.5",
            &[("x-forwarded-for", chain)],
        );
        assert_eq!(got.0, ip("10.0.0.5"), "{chain}");
    }
    let got = run(
        &r,
        PeerKind::Envoy,
        "10.0.0.5",
        &[("x-forwarded-for", "_hidden, 10.0.0.9, 10.0.0.5")],
    );
    assert_eq!(got, (ip("10.0.0.9"), "xff[1]".into(), false));
}

#[test]
fn chain_is_bounded() {
    let r = resolver(trusted(&["10.0.0.0/8"]));
    let mut chain: Vec<String> = vec!["203.0.113.7".into()];
    chain.extend((0..100).map(|i| format!("10.0.{}.{}", i / 250, i % 250 + 1)));
    let peer = "10.9.9.9".to_owned();
    chain.push(peer.clone());
    let got = run(
        &r,
        PeerKind::Envoy,
        &peer,
        &[("x-forwarded-for", &chain.join(", "))],
    );
    assert!(got.0.to_string().starts_with("10.0."), "{got:?}");
    assert_eq!(got.1, format!("xff[{MAX_CHAIN}]"));
}

#[test]
fn forwarded_header() {
    let r = resolver(ClientIpRule {
        header: ForwardHeader::Forwarded,
        ..trusted(&["10.0.0.0/8"])
    });
    let got = run(
        &r,
        PeerKind::Envoy,
        "10.0.0.1",
        &[
            ("x-forwarded-for", "10.0.0.1"),
            (
                "forwarded",
                r#"for=203.0.113.7;proto=https, For="[2001:db8::1]:443";by=10.0.0.9"#,
            ),
        ],
    );
    assert_eq!(got, (ip("2001:db8::1"), "forwarded[1]".into(), false));
    let got = run(
        &r,
        PeerKind::Envoy,
        "10.0.0.1",
        &[
            ("x-forwarded-for", "10.0.0.1"),
            ("forwarded", "for=10.0.0.3, for=\"203.0.113.7:8080\""),
        ],
    );
    assert_eq!(got, (ip("203.0.113.7"), "forwarded[1]".into(), false));
    let got = run(
        &r,
        PeerKind::Envoy,
        "10.0.0.1",
        &[
            ("x-forwarded-for", "10.0.0.1"),
            ("forwarded", "for=203.0.113.7, proto=https"),
        ],
    );
    assert_eq!(
        got.0,
        ip("10.0.0.1"),
        "an element without for= stops the walk"
    );
    assert_eq!(
        forwarded_entries(&headers(&[(
            "forwarded",
            "for=unknown;by=x, for=_hidden, for=198.51.100.4"
        )])),
        vec![None, None, Some(ip("198.51.100.4"))]
    );
}

#[test]
fn forwarded_quoted_strings_keep_element_boundaries() {
    let r = resolver(ClientIpRule {
        header: ForwardHeader::Forwarded,
        ..trusted(&["10.0.0.0/8"])
    });
    for value in [
        "for=198.51.100.7, for=203.0.113.9",
        r#"for="198.51.100.7, for=203.0.113.9"#,
        r#"for="\"198.51.100.7", for=203.0.113.9"#,
        r#"for="198.51.100.7\", for=203.0.113.9"#,
        r#"for=x;by="a,b", for=203.0.113.9"#,
        r#"for="\\", for=203.0.113.9"#,
        "for=198.51.100.7\\, for=203.0.113.9",
    ] {
        let got = run(&r, PeerKind::Envoy, "10.0.0.1", &[("forwarded", value)]);
        assert_eq!(
            got,
            (ip("203.0.113.9"), "forwarded[1]".into(), false),
            "{value}"
        );
    }
    assert_eq!(
        forwarded_entries(&headers(&[(
            "forwarded",
            r#"for="198.51.100.7, for=203.0.113.9;by=10.0.0.9"#
        )])),
        vec![None, Some(ip("203.0.113.9"))]
    );
    assert_eq!(
        forwarded_entries(&headers(&[(
            "forwarded",
            r#"by="x;for=198.51.100.1";for=203.0.113.9"#
        )])),
        vec![Some(ip("203.0.113.9"))]
    );
}

#[test]
fn single_value_headers() {
    let cdn = resolver(ClientIpRule {
        header: ForwardHeader::Custom,
        custom_header: "cf-connecting-ip".into(),
        ..trusted(&["203.0.113.0/24"])
    });
    let got = run(
        &cdn,
        PeerKind::ForwardAuth,
        "203.0.113.20",
        &[
            ("x-forwarded-for", "203.0.113.20"),
            ("cf-connecting-ip", "198.51.100.7"),
        ],
    );
    assert_eq!(got, (ip("198.51.100.7"), "cf-connecting-ip".into(), false));
    let spoof = run(
        &cdn,
        PeerKind::ForwardAuth,
        "198.51.100.200",
        &[
            ("x-forwarded-for", "198.51.100.200"),
            ("cf-connecting-ip", "198.51.100.7"),
        ],
    );
    assert_eq!(
        spoof,
        (ip("198.51.100.200"), "peer".into(), false),
        "untrusted peer"
    );
    let twice = run(
        &cdn,
        PeerKind::ForwardAuth,
        "203.0.113.20",
        &[
            ("cf-connecting-ip", "198.51.100.7"),
            ("cf-connecting-ip", "198.51.100.8"),
        ],
    );
    assert_eq!(twice.0, ip("203.0.113.20"), "two values are not believed");
    let junk = run(
        &cdn,
        PeerKind::ForwardAuth,
        "203.0.113.20",
        &[("cf-connecting-ip", "x")],
    );
    assert_eq!(junk.0, ip("203.0.113.20"));
    let real_ip = resolver(ClientIpRule {
        header: ForwardHeader::XRealIp,
        trusted_hops: 1,
        ..ClientIpRule::default()
    });
    let got = run(
        &real_ip,
        PeerKind::Envoy,
        "10.0.0.5",
        &[("x-real-ip", "203.0.113.70")],
    );
    assert_eq!(got, (ip("203.0.113.70"), "x-real-ip".into(), false));
}

#[test]
fn proxy_protocol_label_and_per_gateway_rules() {
    let mut gateways = BTreeMap::new();
    gateways.insert(
        GatewayKind::Traefik,
        ClientIpRule {
            proxy_protocol: true,
            ..ClientIpRule::default()
        },
    );
    let r = ClientIpResolver::from_config(&ClientIpConfig {
        default: trusted(&["10.0.0.0/8"]),
        gateways,
        ..ClientIpConfig::default()
    });
    let h = headers(&[("x-forwarded-for", "203.0.113.9, 10.0.0.5")]);
    let traefik = r.resolve(
        GatewayKind::Traefik,
        PeerKind::ForwardAuth,
        Some(ip("10.0.0.5")),
        &h,
    );
    assert_eq!(traefik.source, Some(ClientIpSource::ProxyProtocol));
    assert_eq!(traefik.ip, Some(ip("10.0.0.5")));
    let eg = r.resolve(
        GatewayKind::EnvoyGateway,
        PeerKind::Envoy,
        Some(ip("10.0.0.5")),
        &h,
    );
    assert_eq!(eg.ip, Some(ip("203.0.113.9")));
    let mapped = r.resolve(
        GatewayKind::EnvoyGateway,
        PeerKind::Envoy,
        Some(ip("::ffff:10.0.0.5")),
        &h,
    );
    assert_eq!(mapped.ip, Some(ip("203.0.113.9")), "IPv4-mapped peer");
}

#[test]
fn hop_parsing() {
    for (text, want) in [
        ("203.0.113.1", Some("203.0.113.1")),
        (" 203.0.113.1:8443 ", Some("203.0.113.1")),
        ("2001:db8::1", Some("2001:db8::1")),
        ("[2001:db8::1]:443", Some("2001:db8::1")),
        ("[2001:db8::1]", Some("2001:db8::1")),
        ("\"203.0.113.1\"", Some("203.0.113.1")),
        ("::ffff:198.51.100.1", Some("198.51.100.1")),
        ("unknown", None),
        ("", None),
        ("203.0.113.256", None),
    ] {
        assert_eq!(parse_hop(text.as_bytes()), want.map(ip), "{text}");
    }
    assert!(is_private(ip("172.16.0.1")) && is_private(ip("100.127.0.1")));
    assert!(is_private(ip("fe80::1")) && is_private(ip("::1")));
    assert!(!is_private(ip("203.0.113.1")) && !is_private(ip("100.128.0.1")));
}

#[test]
fn stats_window_and_overflow() {
    let stats = ClientIpStats::default();
    let t0 = Instant::now();
    for i in 0..10 {
        stats.record_at(
            GatewayKind::Traefik,
            Some("middleware/shop/fastwaf-a"),
            i < 7,
            t0,
        );
    }
    stats.record_at(GatewayKind::EnvoyGateway, None, false, t0);
    let r = stats.report_at(t0);
    assert_eq!(r.len(), 2);
    assert_eq!(r[0].gateway, "envoy-gateway");
    assert_eq!(r[0].binding, "");
    assert_eq!((r[1].requests, r[1].shared_peer), (10, 7));
    // One bucket later the counts are still in the window; two buckets later they are gone.
    let r = stats.report_at(t0 + BUCKET + Duration::from_secs(1));
    assert_eq!((r[1].requests, r[1].shared_peer), (10, 7));
    stats.record_at(
        GatewayKind::Traefik,
        Some("middleware/shop/fastwaf-a"),
        true,
        t0 + BUCKET + Duration::from_secs(2),
    );
    let r = stats.report_at(t0 + BUCKET * 2 + Duration::from_secs(3));
    assert_eq!(r.len(), 1);
    assert_eq!((r[0].requests, r[0].shared_peer), (1, 1));
    assert!(stats.report_at(t0 + BUCKET * 5).is_empty());

    let many = ClientIpStats::default();
    for i in 0..(MAX_TRACKED_BINDINGS + 10) {
        many.record_at(
            GatewayKind::Traefik,
            Some(&format!("middleware/ns/m{i}")),
            false,
            t0,
        );
    }
    let r = many.report_at(t0);
    assert_eq!(r.len(), MAX_TRACKED_BINDINGS + 1);
    assert_eq!(
        r.iter().find(|o| o.binding.is_empty()).unwrap().requests,
        10
    );
}

#[test]
fn an_istio_gateway_can_have_its_own_rule() {
    let hops = |n| ClientIpRule {
        trusted_hops: n,
        ..ClientIpRule::default()
    };
    let r = ClientIpResolver::from_config(&ClientIpConfig {
        gateways: std::collections::BTreeMap::from([(GatewayKind::Istio, hops(2))]),
        istio_gateways: vec![fastwaf_ir::ClientIpGatewayIr {
            namespace: "infra".into(),
            name: "public".into(),
            rule: hops(1),
        }],
        ..ClientIpConfig::default()
    });
    let mut h = HeaderList::new();
    h.push(
        &b"x-forwarded-for"[..],
        &b"203.0.113.250, 203.0.113.7, 198.51.100.10"[..],
    );
    let peer = "198.51.100.10".parse().ok();
    let ip = |kind, ns: &str, name: &str| {
        let gateway = (ns.to_owned(), name.to_owned());
        r.resolve_at(kind, Some(&gateway), PeerKind::Envoy, peer, &h)
            .ip
            .map(|ip| ip.to_string())
            .unwrap_or_default()
    };
    assert_eq!(ip(GatewayKind::Istio, "infra", "public"), "203.0.113.7");
    assert_eq!(ip(GatewayKind::Istio, "infra", "other"), "203.0.113.250");
    assert_eq!(ip(GatewayKind::Istio, "shop", "public"), "203.0.113.250");
    assert_eq!(
        ip(GatewayKind::Kgateway, "infra", "public"),
        "198.51.100.10"
    );
}
