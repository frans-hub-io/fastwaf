use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use fastwaf_gw_model::ir::{GwPolicyIr, ProtocolIr};
use fastwaf_snapshot::ObjectKind;
use serde_json::{Value, json};

use super::*;
use crate::certs::tests::{ca_config_map, secret, test_ca, test_pem};
use crate::model::{
    BrokerPolicyView, ClassView, GatewayView, GrantView, ListenerOverrideView, ListenerPolicyView,
    RouteView, ServiceView,
};
use crate::status::Condition;

mod http;
mod route_policy;

const NS: &str = "app";

fn now() -> DateTime<Utc> {
    DateTime::parse_from_rfc3339("2026-12-19T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc)
}

fn class(name: &str, controller: &str) -> ClassView {
    ClassView::from_value(&json!({
        "metadata": {"name": name, "generation": 1},
        "spec": {"controllerName": controller}
    }))
    .unwrap()
}

fn gateway(name: &str, generation: i64, listeners: Value) -> GatewayView {
    GatewayView::from_value(&json!({
        "metadata": {"namespace": NS, "name": name, "uid": format!("uid-{name}"), "generation": generation},
        "spec": {"gatewayClassName": "fastwaf", "listeners": listeners}
    }))
    .unwrap()
}

fn route(kind: RouteKindIr, ns: &str, name: &str, created: &str, spec: Value) -> RouteView {
    RouteView::from_value(
        kind,
        &json!({
            "metadata": {"namespace": ns, "name": name, "generation": 2, "creationTimestamp": created},
            "spec": spec
        }),
    )
    .unwrap()
}

fn service(ns: &str, name: &str, ip: &str, port: i64, app_protocol: Option<&str>) -> ServiceView {
    let mut p = json!({"name": "p", "port": port, "targetPort": port + 1000});
    if let Some(a) = app_protocol {
        p["appProtocol"] = json!(a);
    }
    ServiceView::from_value(&json!({
        "metadata": {"namespace": ns, "name": name},
        "spec": {"clusterIP": ip, "ports": [p], "selector": {"app": name}}
    }))
    .unwrap()
}

fn certificate(name: &str, crt: &str, key: &str) -> Loaded<ListenerCert> {
    Loaded::new(
        crate::certs::certificate(&secret(NS, name, crt, key), b"salt").map(ListenerCert::new),
    )
}

fn world() -> GwWorld {
    let mut w = GwWorld {
        controller_name: CONTROLLER_NAME.into(),
        controller_namespace: "fastwaf-system".into(),
        gateway_namespaces: vec![NS.into()],
        dataplane: DataPlaneTemplate {
            image: "example.com/fastwaf:dev".into(),
            replicas: 2,
            service_type: "LoadBalancer".into(),
            controller_san: "fastwaf-gateway-controller.fastwaf-system.svc".into(),
            ..DataPlaneTemplate::default()
        },
        bundle_version: Some("v1.7.1".into()),
        ..GwWorld::default()
    };
    w.classes
        .insert("fastwaf".into(), class("fastwaf", CONTROLLER_NAME));
    w.namespaces.insert(
        NS.into(),
        BTreeMap::from([(crate::tenancy::CLASS_LABEL.to_owned(), "fastwaf".to_owned())]),
    );
    w.namespaces.insert(
        "other".into(),
        BTreeMap::from([("team".into(), "iot".into())]),
    );
    w.services.insert(
        NsName::new(NS, "broker"),
        service(NS, "broker", "198.51.100.10", 1883, Some("mqtt")),
    );
    w.services.insert(
        NsName::new(NS, "echo"),
        service(NS, "echo", "198.51.100.11", 8080, None),
    );
    w.services.insert(
        NsName::new("other", "remote"),
        service("other", "remote", "198.51.100.12", 9000, None),
    );
    w.secrets.insert(
        NsName::new(NS, "cert"),
        certificate("cert", "server.crt", "server.key"),
    );
    w.secrets.insert(
        NsName::new(NS, "mismatch"),
        certificate("mismatch", "server.crt", "controller.key"),
    );
    w
}

fn add_gateway(w: &mut GwWorld, g: GatewayView) -> NsName {
    let k = g.meta.key.clone();
    w.gateways.insert(k.clone(), g);
    k
}

fn cond<'a>(cs: &'a [Condition], t: &str) -> &'a Condition {
    find(cs, t).unwrap_or_else(|| panic!("no {t} in {cs:?}"))
}

fn listener<'a>(p: &'a GatewayPlan, name: &str) -> &'a ListenerStatusPatch {
    p.gateway_status
        .listeners
        .iter()
        .find(|l| l.name == name)
        .unwrap()
}

fn parents<'a>(p: &'a GatewayPlan, name: &str) -> &'a [RouteParentStatusPatch] {
    &p.route_status
        .iter()
        .find(|(k, _)| k.name.name == name)
        .unwrap_or_else(|| panic!("no status for {name}"))
        .1
}

fn applied(w: &mut GwWorld, key: &NsName, p: &GatewayPlan) {
    let s = p.snapshot.as_ref().unwrap();
    w.dataplanes.insert(
        key.clone(),
        DataPlaneObservation {
            addresses: vec![("IPAddress".into(), "203.0.113.5".into())],
            ready_applied: vec![s.object_digests()],
            pods: 2,
            ready_pods: 1,
            snapshot_error: None,
            bind_failures: BTreeMap::new(),
            ..DataPlaneObservation::default()
        },
    );
}

fn sealed_valid(p: &GatewayPlan) {
    let s = p.snapshot.as_ref().unwrap();
    let (manifest, objects) = s.seal_at(1, 1, "test", now()).unwrap();
    manifest.verify_gateway().unwrap();
    assert_eq!(objects.len(), manifest.objects.len());
    fastwaf_gw_model::ir::validate(&manifest, &s.settings, &s.topology).unwrap();
}

#[test]
fn class_status_reports_features_and_version() {
    let mut w = world();
    let c = plan_class(&w, "fastwaf").unwrap();
    assert!(cond(&c.conditions, types::ACCEPTED).status);
    assert!(cond(&c.conditions, types::SUPPORTED_VERSION).status);
    assert_eq!(c.supported_features, SUPPORTED_FEATURES);
    assert!(SUPPORTED_FEATURES.windows(2).all(|w| w[0] < w[1]));
    assert!(
        c.supported_features
            .iter()
            .any(|f| f == "TLSRouteModeMixed"),
        "Terminate and Passthrough listeners share a port (A2), so the class claims TLSRouteModeMixed \
         and the conformance suite skips TLSRouteListenerMixedTerminationNotSupported"
    );
    w.bundle_version = Some("v1.5.1".into());
    let c = plan_class(&w, "fastwaf").unwrap();
    assert_eq!(
        cond(&c.conditions, types::ACCEPTED).reason,
        reasons::UNSUPPORTED_VERSION
    );
    w.bundle_version = Some("v1.6.0".into());
    assert!(
        cond(
            &plan_class(&w, "fastwaf").unwrap().conditions,
            types::ACCEPTED
        )
        .status
    );
    w.classes.insert(
        "params".into(),
        ClassView::from_value(&json!({
            "metadata": {"name": "params", "generation": 4},
            "spec": {"controllerName": CONTROLLER_NAME, "parametersRef": {"group": "", "kind": "ConfigMap", "name": "x"}}
        }))
        .unwrap(),
    );
    let c = plan_class(&w, "params").unwrap();
    let a = cond(&c.conditions, types::ACCEPTED);
    assert_eq!(
        (a.status, a.reason.as_str(), a.observed_generation),
        (false, reasons::INVALID_PARAMETERS, 4)
    );
    w.classes
        .insert("other".into(), class("other", "example.com/other"));
    assert!(plan_class(&w, "other").is_none());
    assert_eq!(w.our_classes(), ["fastwaf", "params"]);
}

#[test]
fn listener_protocols_and_ports() {
    let mut w = world();
    let k = add_gateway(
        &mut w,
        gateway(
            "gw",
            3,
            json!([
                {"name": "tcp", "port": 1883, "protocol": "TCP"},
                {"name": "udp", "port": 5683, "protocol": "UDP"},
                {"name": "other", "port": 80, "protocol": "example.com/other"},
                {"name": "admin", "port": 9090, "protocol": "TCP"},
                {"name": "tls", "port": 8883, "protocol": "TLS", "tls": {"mode": "Passthrough"}}
            ]),
        ),
    );
    let p = plan_gateway(&w, &k, now());
    let gs = &p.gateway_status;
    let acc = cond(&gs.conditions, types::ACCEPTED);
    assert!(acc.status);
    assert_eq!(acc.reason, reasons::LISTENERS_NOT_VALID);
    let other = listener(&p, "other");
    assert_eq!(
        cond(&other.conditions, types::ACCEPTED).reason,
        reasons::UNSUPPORTED_PROTOCOL
    );
    assert!(other.supported_kinds.is_empty());
    assert_eq!(
        cond(&other.conditions, types::PROGRAMMED).reason,
        reasons::INVALID
    );
    assert_eq!(
        cond(&listener(&p, "admin").conditions, types::ACCEPTED).reason,
        reasons::PORT_UNAVAILABLE
    );
    assert_eq!(listener(&p, "tcp").supported_kinds, ["TCPRoute"]);
    assert_eq!(listener(&p, "udp").supported_kinds, ["UDPRoute"]);
    assert_eq!(listener(&p, "tls").supported_kinds, ["TLSRoute"]);
    for l in &gs.listeners {
        for c in &l.conditions {
            assert_eq!(c.observed_generation, 3, "{c:?}");
        }
    }
    let s = p.snapshot.as_ref().unwrap();
    assert_eq!(s.topology.listeners.len(), 3);
    assert_eq!(s.settings.gateway.generation, 3);
    let prov = p.provision.as_ref().unwrap();
    assert_eq!(prov.service["spec"]["ports"].as_array().unwrap().len(), 3);
    sealed_valid(&p);

    let k2 = add_gateway(
        &mut w,
        gateway(
            "other-only",
            1,
            json!([{"name": "other", "port": 80, "protocol": "example.com/other"}]),
        ),
    );
    let p2 = plan_gateway(&w, &k2, now());
    let acc = cond(&p2.gateway_status.conditions, types::ACCEPTED);
    assert_eq!(
        (acc.status, acc.reason.as_str()),
        (false, reasons::LISTENERS_NOT_VALID)
    );
    assert!(p2.snapshot.is_none());
    assert!(p2.provision.is_none());
    assert_eq!(
        cond(&p2.gateway_status.conditions, types::PROGRAMMED).reason,
        reasons::INVALID
    );
}

#[test]
fn static_addresses_and_unaccepted_classes_are_refused() {
    let mut w = world();
    let mut g = gateway(
        "gw",
        1,
        json!([{"name": "tcp", "port": 1883, "protocol": "TCP"}]),
    );
    g.has_addresses = true;
    let k = add_gateway(&mut w, g);
    let p = plan_gateway(&w, &k, now());
    assert_eq!(
        cond(&p.gateway_status.conditions, types::ACCEPTED).reason,
        reasons::UNSUPPORTED_ADDRESS
    );
    assert!(p.snapshot.is_none());
    w.gateways.get_mut(&k).unwrap().has_addresses = false;
    w.bundle_version = Some("v1.0.0".into());
    let p = plan_gateway(&w, &k, now());
    let a = cond(&p.gateway_status.conditions, types::ACCEPTED);
    assert_eq!((a.status, a.reason.as_str()), (false, reasons::PENDING));
    w.classes
        .insert("fastwaf".into(), class("fastwaf", "example.com/other"));
    assert!(w.our_gateways().is_empty());
    let p = plan_gateway(&w, &k, now());
    assert!(p.class_status.is_none() && p.gateway_status.conditions.is_empty());
}

#[test]
fn certificates_come_only_from_the_gateway_namespace() {
    let mut w = world();
    w.grants.push(
        GrantView::from_value(&json!({
            "metadata": {"namespace": "other", "name": "g"},
            "spec": {"from": [{"group": GATEWAY_GROUP, "kind": "Gateway", "namespace": NS}], "to": [{"group": "", "kind": "Secret"}]}
        }))
        .unwrap(),
    );
    let tls = |name: &str, refs: Value| json!({"name": name, "port": 8000 + name.len(), "protocol": "TLS", "hostname": format!("{name}.example.com"), "tls": {"mode": "Terminate", "certificateRefs": refs}});
    let k = add_gateway(
        &mut w,
        gateway(
            "gw",
            1,
            json!([
                tls("ok", json!([{"name": "cert"}])),
                tls("crossns", json!([{"name": "cert", "namespace": "other"}])),
                tls("missing", json!([{"name": "nope"}])),
                tls("badkey", json!([{"name": "mismatch"}])),
                tls(
                    "kind",
                    json!([{"group": "example.com", "kind": "Cert", "name": "cert"}])
                )
            ]),
        ),
    );
    let p = plan_gateway(&w, &k, now());
    let rr = |n: &str| cond(&listener(&p, n).conditions, types::RESOLVED_REFS).clone();
    assert!(rr("ok").status);
    assert_eq!(rr("crossns").reason, reasons::REF_NOT_PERMITTED);
    assert_eq!(rr("missing").reason, reasons::INVALID_CERTIFICATE_REF);
    assert_eq!(rr("badkey").reason, reasons::INVALID_CERTIFICATE_REF);
    assert_eq!(rr("kind").reason, reasons::INVALID_CERTIFICATE_REF);
    assert!(cond(&listener(&p, "badkey").conditions, types::ACCEPTED).status);
    assert_eq!(
        cond(&listener(&p, "badkey").conditions, types::PROGRAMMED).reason,
        reasons::INVALID
    );
    assert_eq!(p.events.iter().filter(|e| e.warning).count(), 4);
    assert!(p.events.iter().all(|e| !e.note.contains("PRIVATE")));
    let s = p.snapshot.as_ref().unwrap();
    assert_eq!(s.topology.listeners.len(), 1);
    let l = &s.topology.listeners[0];
    let certs = &l.tls.as_ref().unwrap().certificates;
    assert_eq!(certs.len(), 1);
    assert_eq!(s.object(&certs[0]).unwrap().0, ObjectKind::GwTlsCert);
    assert!(!format!("{p:?}").contains("PRIVATE KEY"));
    sealed_valid(&p);

    w.gateway_namespaces = vec!["elsewhere".into()];
    let p = plan_gateway(&w, &k, now());
    let c = cond(&listener(&p, "ok").conditions, types::RESOLVED_REFS);
    assert_eq!(c.reason, reasons::INVALID_CERTIFICATE_REF);
    assert!(c.message.contains("gateway.namespaces"));
}

fn frontend_gateway(w: &mut GwWorld, frontend: Value) -> NsName {
    let tls = |name: &str, port: u16, host: &str, mode: &str| {
        let mut l = json!({"name": name, "port": port, "protocol": "TLS", "hostname": host, "tls": {"mode": mode}});
        if mode == "Terminate" {
            l["tls"]["certificateRefs"] = json!([{"name": "cert"}]);
        }
        l
    };
    let g = GatewayView::from_value(&json!({
        "metadata": {"namespace": NS, "name": "gw", "uid": "uid-gw", "generation": 3},
        "spec": {
            "gatewayClassName": "fastwaf",
            "tls": {"frontend": frontend},
            "listeners": [
                tls("a", 8883, "a.example.com", "Terminate"),
                tls("pass", 8883, "p.example.com", "Passthrough"),
                tls("b", 8884, "b.example.com", "Terminate"),
                {"name": "tcp", "port": 1883, "protocol": "TCP"}
            ]
        }
    }))
    .unwrap();
    add_gateway(w, g)
}

fn ca_ref(name: &str) -> Value {
    json!({"group": "", "kind": "ConfigMap", "name": name})
}

fn validation(refs: Value) -> Value {
    json!({"validation": {"caCertificateRefs": refs}})
}

fn with_ca(w: &mut GwWorld, name: &str, pem: &str) {
    w.ca_config_maps.insert(
        NsName::new(NS, name),
        Loaded::new(crate::certs::client_ca(&ca_config_map(NS, name, pem))),
    );
}

fn client_auth(p: &GatewayPlan, name: &str) -> (ClientAuth, Option<String>) {
    let s = p.snapshot.as_ref().unwrap();
    let tls = topo_listener(p, name).tls.as_ref().unwrap();
    let ca = tls.client_ca.map(|d| {
        let (kind, bytes) = s.object(&d).unwrap();
        assert_eq!(kind, ObjectKind::GwClientCa);
        let ca: ClientCaIr = serde_json::from_slice(bytes).unwrap();
        ca.bundle_pem
    });
    (tls.client_auth, ca)
}

fn handshake(p: &GatewayPlan, listener: &str, client: Option<(&str, &str)>) -> bool {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    fastwaf_snapshot::tls::ensure_crypto_provider();
    let s = p.snapshot.as_ref().unwrap();
    let (manifest, objects) = s.seal_at(1, 1, "test", now()).unwrap();
    let certs = manifest
        .objects
        .iter()
        .filter(|o| o.kind.is_secret())
        .map(|o| {
            let c = fastwaf_gw_model::apply::parse_tls_cert(o.digest, objects[&o.digest].to_vec());
            (o.digest, std::sync::Arc::new(c.unwrap()))
        })
        .collect();
    let secrets = fastwaf_gw_model::apply::SecretMap {
        certs,
        ..Default::default()
    };
    let snapshot =
        fastwaf_gw_model::apply::build_gateway_snapshot(&manifest, &objects, &secrets, None)
            .unwrap();
    let id = topo_listener(p, listener).id;
    let server = snapshot.listener(id).unwrap().tls.clone().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(
        CertificateDer::pem_slice_iter(&test_pem("ca.crt")).map(Result::unwrap),
    );
    let builder = rustls::ClientConfig::builder_with_provider(
        rustls::crypto::aws_lc_rs::default_provider().into(),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots);
    let config = match client {
        Some((crt, key)) => builder
            .with_client_auth_cert(
                CertificateDer::pem_slice_iter(&test_pem(crt))
                    .map(Result::unwrap)
                    .collect(),
                PrivateKeyDer::from_pem_slice(&test_pem(key)).unwrap(),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    let name = "fastwaf-dataplane.fastwaf-system.svc".try_into().unwrap();
    let mut c = rustls::ClientConnection::new(std::sync::Arc::new(config), name).unwrap();
    let mut s = rustls::ServerConnection::new(server).unwrap();
    for _ in 0..10 {
        let mut buf = Vec::new();
        while c.wants_write() {
            c.write_tls(&mut buf).unwrap();
        }
        let mut r = buf.as_slice();
        while !r.is_empty() {
            s.read_tls(&mut r).unwrap();
            if s.process_new_packets().is_err() {
                return false;
            }
        }
        let mut buf = Vec::new();
        while s.wants_write() {
            s.write_tls(&mut buf).unwrap();
        }
        let mut r = buf.as_slice();
        while !r.is_empty() {
            c.read_tls(&mut r).unwrap();
            c.process_new_packets().unwrap();
        }
    }
    !s.is_handshaking() && !c.is_handshaking()
}

#[test]
fn frontend_validation_requires_client_certificates_of_the_named_ca() {
    let mut w = world();
    with_ca(&mut w, "devices", &test_ca("ca.crt"));
    with_ca(&mut w, "others", &test_ca("ca2.crt"));
    let k = frontend_gateway(
        &mut w,
        json!({
            "default": validation(json!([ca_ref("devices")])),
            "perPort": [{"port": 8884, "tls": validation(json!([ca_ref("others")]))}]
        }),
    );
    let p = plan_gateway(&w, &k, now());
    sealed_valid(&p);
    for l in ["a", "pass", "b", "tcp"] {
        assert!(cond(&listener(&p, l).conditions, types::ACCEPTED).status);
        assert!(cond(&listener(&p, l).conditions, types::RESOLVED_REFS).status);
    }
    let (auth, ca) = client_auth(&p, "a");
    assert_eq!(auth, ClientAuth::Required);
    let (other_auth, other) = client_auth(&p, "b");
    assert_eq!(other_auth, ClientAuth::Required);
    assert_ne!(ca, other);
    assert_eq!(client_auth(&p, "pass"), (ClientAuth::None, None));
    assert!(topo_listener(&p, "tcp").tls.is_none());
    let of_ca = Some(("controller.crt", "controller.key"));
    assert!(handshake(&p, "a", of_ca));
    assert!(!handshake(&p, "a", None), "no certificate");
    assert!(!handshake(&p, "b", of_ca), "a certificate of another CA");

    with_ca(&mut w, "devices", &test_ca("ca2.crt"));
    let rotated = plan_gateway(&w, &k, now());
    assert!(!handshake(&rotated, "a", of_ca), "the CA was replaced");
    with_ca(
        &mut w,
        "devices",
        &format!("{}{}", test_ca("ca2.crt"), test_ca("ca.crt")),
    );
    assert!(handshake(&plan_gateway(&w, &k, now()), "a", of_ca));
}

#[test]
fn a_per_port_entry_replaces_the_default_validation() {
    let mut w = world();
    with_ca(&mut w, "devices", &test_ca("ca.crt"));
    let k = frontend_gateway(
        &mut w,
        json!({
            "default": validation(json!([ca_ref("devices")])),
            "perPort": [{"port": 8884, "tls": {}}]
        }),
    );
    let p = plan_gateway(&w, &k, now());
    assert_eq!(client_auth(&p, "a").0, ClientAuth::Required);
    assert_eq!(client_auth(&p, "b"), (ClientAuth::None, None));
    assert!(handshake(&p, "b", None));
    let k = frontend_gateway(
        &mut w,
        json!({"default": {}, "perPort": [{"port": 8884, "tls": validation(json!([ca_ref("devices")]))}]}),
    );
    let p = plan_gateway(&w, &k, now());
    assert_eq!(client_auth(&p, "a").0, ClientAuth::None);
    assert_eq!(client_auth(&p, "b").0, ClientAuth::Required);
}

#[test]
fn a_listener_whose_client_ca_does_not_resolve_is_not_programmed() {
    let mut w = world();
    with_ca(&mut w, "devices", &test_ca("ca.crt"));
    with_ca(&mut w, "garbage", "not a certificate");
    let no_ca = reasons::NO_VALID_CA_CERTIFICATE;
    let bad_ref = reasons::INVALID_CA_CERTIFICATE_REF;
    let cases = [
        (json!([ca_ref("nope")]), bad_ref, Some(no_ca)),
        (json!([ca_ref("garbage")]), bad_ref, Some(no_ca)),
        (json!([]), bad_ref, Some(no_ca)),
        (
            json!([{"group": "", "kind": "ConfigMap"}]),
            bad_ref,
            Some(no_ca),
        ),
        (
            json!([{"group": "", "kind": "Secret", "name": "devices"}]),
            reasons::INVALID_CA_CERTIFICATE_KIND,
            Some(no_ca),
        ),
        (
            json!([{"group": "", "kind": "ConfigMap", "name": "devices", "namespace": "other"}]),
            reasons::REF_NOT_PERMITTED,
            Some(no_ca),
        ),
        (json!([ca_ref("devices"), ca_ref("nope")]), bad_ref, None),
    ];
    for (refs, reason, not_accepted) in cases {
        let k = frontend_gateway(&mut w, json!({"default": validation(refs.clone())}));
        let p = plan_gateway(&w, &k, now());
        for l in ["a", "b"] {
            let cs = &listener(&p, l).conditions;
            let rr = cond(cs, types::RESOLVED_REFS);
            assert!(!rr.status && rr.reason == reason, "{refs}: {rr:?}");
            let acc = cond(cs, types::ACCEPTED);
            assert_eq!(acc.status, not_accepted.is_none(), "{refs}: {acc:?}");
            if let Some(r) = not_accepted {
                assert_eq!(acc.reason, r, "{refs}");
            }
            assert!(!cond(cs, types::PROGRAMMED).status);
        }
        let names: Vec<&str> = p
            .snapshot
            .as_ref()
            .unwrap()
            .topology
            .listeners
            .iter()
            .map(|l| l.name.as_str())
            .collect();
        assert_eq!(names, ["tcp", "pass"], "{refs}");
        assert_eq!(p.events.iter().filter(|e| e.reason == reason).count(), 2);
        sealed_valid(&p);
    }

    let mut fallback = validation(json!([ca_ref("devices")]));
    fallback["validation"]["mode"] = json!("AllowInsecureFallback");
    let k = frontend_gateway(&mut w, json!({"default": fallback}));
    let p = plan_gateway(&w, &k, now());
    let acc = cond(&listener(&p, "a").conditions, types::ACCEPTED);
    assert_eq!(acc.reason, reasons::UNSUPPORTED_VALUE);
    assert!(
        acc.message.contains("AllowInsecureFallback"),
        "{}",
        acc.message
    );

    let k = frontend_gateway(
        &mut w,
        json!({"default": validation(json!([ca_ref("devices")]))}),
    );
    w.gateway_namespaces = vec!["elsewhere".into()];
    let p = plan_gateway(&w, &k, now());
    let acc = cond(&listener(&p, "a").conditions, types::ACCEPTED);
    assert_eq!(acc.reason, no_ca);
    assert!(
        acc.message.contains("gateway.namespaces"),
        "{}",
        acc.message
    );
}

#[test]
fn route_kinds_and_conflicts() {
    let mut w = world();
    let k = add_gateway(
        &mut w,
        gateway(
            "gw",
            1,
            json!([
                {"name": "kinds", "port": 1000, "protocol": "TCP", "allowedRoutes": {"kinds": [{"kind": "TCPRoute"}, {"kind": "HTTPRoute"}]}},
                {"name": "a", "port": 2000, "protocol": "TCP"},
                {"name": "b", "port": 2000, "protocol": "TLS", "tls": {"mode": "Passthrough"}},
                {"name": "c", "port": 3000, "protocol": "TCP"},
                {"name": "d", "port": 3000, "protocol": "TCP"},
                {"name": "e", "port": 4000, "protocol": "TCP"},
                {"name": "f", "port": 4000, "protocol": "UDP"},
                {"name": "t1", "port": 443, "protocol": "TLS", "hostname": "a.example.com", "tls": {"mode": "Passthrough"}},
                {"name": "t2", "port": 443, "protocol": "TLS", "hostname": "b.example.com", "tls": {"mode": "Passthrough"}}
            ]),
        ),
    );
    let p = plan_gateway(&w, &k, now());
    let kinds = listener(&p, "kinds");
    assert_eq!(kinds.supported_kinds, ["TCPRoute"]);
    assert_eq!(
        cond(&kinds.conditions, types::RESOLVED_REFS).reason,
        reasons::INVALID_ROUTE_KINDS
    );
    for n in ["a", "b"] {
        let c = cond(&listener(&p, n).conditions, types::CONFLICTED);
        assert_eq!(
            (c.status, c.reason.as_str()),
            (true, reasons::PROTOCOL_CONFLICT)
        );
    }
    for n in ["c", "d"] {
        assert_eq!(
            cond(&listener(&p, n).conditions, types::CONFLICTED).reason,
            reasons::HOSTNAME_CONFLICT
        );
    }
    for n in ["e", "f", "t1", "t2"] {
        assert!(
            !cond(&listener(&p, n).conditions, types::CONFLICTED).status,
            "{n}"
        );
    }
    let shadowed = cond(&listener(&p, "d").conditions, types::PROGRAMMED);
    assert!(!shadowed.status);
    let t2 = cond(&listener(&p, "t2").conditions, types::PROGRAMMED);
    assert_eq!(
        t2.reason,
        cond(&p.gateway_status.conditions, types::PROGRAMMED).reason,
        "t2 shares 443 with t1 and follows the Gateway"
    );
    let names: Vec<&str> = p
        .snapshot
        .as_ref()
        .unwrap()
        .topology
        .listeners
        .iter()
        .map(|l| l.name.as_str())
        .collect();
    let mut sorted = names.clone();
    sorted.sort();
    assert_eq!(sorted, ["e", "f", "t1", "t2"]);
    sealed_valid(&p);
}

fn tcp_gateway(w: &mut GwWorld) -> NsName {
    add_gateway(
        w,
        gateway(
            "gw",
            1,
            json!([
                {"name": "mqtt", "port": 1883, "protocol": "TCP"},
                {"name": "tls", "port": 8883, "protocol": "TLS", "hostname": "*.example.com", "tls": {"certificateRefs": [{"name": "cert"}]}},
                {"name": "pass", "port": 9443, "protocol": "TLS", "hostname": "pass.example.com", "tls": {"mode": "Passthrough"}},
                {"name": "udp", "port": 5683, "protocol": "UDP", "allowedRoutes": {"namespaces": {"from": "Selector", "selector": {"matchLabels": {"team": "iot"}}}}}
            ]),
        ),
    )
}

fn backends(name: &str, port: i64) -> Value {
    json!([{"backendRefs": [{"name": name, "port": port}]}])
}

#[test]
fn routes_attach_by_section_kind_namespace_and_hostname() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let t0 = "2026-01-01T00:00:00Z";
    w.routes = vec![
        route(
            RouteKindIr::Tcp,
            NS,
            "old",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "mqtt"}], "rules": backends("broker", 1883)}),
        ),
        route(
            RouteKindIr::Tcp,
            NS,
            "young",
            "2026-02-01T00:00:00Z",
            json!({"parentRefs": [{"name": "gw", "port": 1883}], "rules": backends("broker", 1883)}),
        ),
        route(
            RouteKindIr::Tcp,
            NS,
            "nosection",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "nope"}], "rules": backends("broker", 1883)}),
        ),
        route(
            RouteKindIr::Tcp,
            NS,
            "wrongkind",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "tls"}], "rules": backends("broker", 1883)}),
        ),
        route(
            RouteKindIr::Udp,
            NS,
            "samens",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "udp"}], "rules": backends("echo", 8080)}),
        ),
        route(
            RouteKindIr::Udp,
            "other",
            "selected",
            t0,
            json!({"parentRefs": [{"name": "gw", "namespace": NS}], "rules": backends("remote", 9000)}),
        ),
        route(
            RouteKindIr::Tls,
            NS,
            "host",
            t0,
            json!({"parentRefs": [{"name": "gw"}], "hostnames": ["a.example.com", "x.example.org"], "rules": backends("broker", 1883)}),
        ),
        route(
            RouteKindIr::Tls,
            NS,
            "nohost",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "tls"}], "hostnames": ["x.example.org"], "rules": backends("broker", 1883)}),
        ),
        route(
            RouteKindIr::Tcp,
            NS,
            "elsewhere",
            t0,
            json!({"parentRefs": [{"name": "other-gw"}], "rules": backends("broker", 1883)}),
        ),
    ];
    let p = plan_gateway(&w, &k, now());
    let accepted = |n: &str| cond(&parents(&p, n)[0].conditions, types::ACCEPTED).clone();
    assert!(accepted("old").status);
    assert!(accepted("young").status);
    assert_eq!(accepted("nosection").reason, reasons::NO_MATCHING_PARENT);
    assert_eq!(
        accepted("wrongkind").reason,
        reasons::NOT_ALLOWED_BY_LISTENERS
    );
    assert_eq!(accepted("samens").reason, reasons::NOT_ALLOWED_BY_LISTENERS);
    assert!(accepted("selected").status);
    assert!(accepted("host").status);
    assert_eq!(
        accepted("nohost").reason,
        reasons::NO_MATCHING_LISTENER_HOSTNAME
    );
    assert!(
        p.route_status
            .iter()
            .all(|(k, _)| k.name.name != "elsewhere")
    );
    assert_eq!(accepted("old").observed_generation, 2);
    assert_eq!(
        parents(&p, "selected")[0].parent_ref,
        json!({"name": "gw", "namespace": NS})
    );
    assert_eq!(listener(&p, "mqtt").attached_routes, 2);
    assert_eq!(listener(&p, "udp").attached_routes, 1);
    assert_eq!(listener(&p, "tls").attached_routes, 1);
    assert_eq!(listener(&p, "pass").attached_routes, 0);
    let s = p.snapshot.as_ref().unwrap();
    let names: Vec<&str> = s.topology.routes.iter().map(|r| r.name.as_str()).collect();
    assert!(
        names.contains(&"old") && !names.contains(&"young"),
        "{names:?}"
    );
    let host = s.topology.routes.iter().find(|r| r.name == "host").unwrap();
    assert_eq!(host.hostnames, ["a.example.com"]);
    let old = s.topology.routes.iter().find(|r| r.name == "old").unwrap();
    assert!(matches!(old.protocol, Some(ProtocolIr::Mqtt { .. })));
    assert!(host.protocol.is_some());
    sealed_valid(&p);
}

#[test]
fn headless_services_are_reached_at_their_endpoints() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let key = NsName::new(NS, "headless");
    let svc = service(NS, "headless", "None", 1883, None);
    let port = svc.ports[0].name.clone().unwrap_or_default();
    w.services.insert(key.clone(), svc);
    w.routes = vec![route(
        RouteKindIr::Tcp,
        NS,
        "r",
        "2026-01-01T00:00:00Z",
        json!({"parentRefs": [{"name": "gw"}], "rules": [{"backendRefs": [{"name": "headless", "port": 1883}]}]}),
    )];
    assert_eq!(w.direct_backends(), BTreeSet::from([key.clone()]));
    let none = plan_gateway(&w, &k, now());
    let to: SocketAddr = "203.0.113.7:11883".parse().unwrap();
    w.endpoints = BTreeMap::from([(key, BTreeMap::from([(port, BTreeSet::from([to]))]))]);
    let p = plan_gateway(&w, &k, now());
    assert!(cond(&parents(&p, "r")[0].conditions, types::RESOLVED_REFS).status);
    let addresses = |p: &GatewayPlan| {
        let s = p.snapshot.as_ref().unwrap();
        let digest = &s.topology.routes[0].backends[0].endpoints;
        let e: EndpointsIr = serde_json::from_slice(s.object(digest).unwrap().1).unwrap();
        e.addresses
    };
    assert!(addresses(&none).is_empty());
    assert_eq!(addresses(&p), [to]);
}

#[test]
fn backend_references_are_resolved() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let t0 = "2026-01-01T00:00:00Z";
    let r = |name: &str, refs: Value| {
        route(
            RouteKindIr::Tcp,
            NS,
            name,
            t0,
            json!({"parentRefs": [{"name": "gw"}], "rules": [{"backendRefs": refs}]}),
        )
    };
    w.services.insert(
        NsName::new(NS, "headless"),
        service(NS, "headless", "None", 1883, None),
    );
    let mut external = service(NS, "external", "", 1883, None);
    external.type_ = "ExternalName".into();
    external.cluster_ips.clear();
    w.services.insert(external.key.clone(), external);
    w.routes = vec![
        r("missing", json!([{"name": "nope", "port": 1}])),
        r(
            "cross",
            json!([{"name": "remote", "namespace": "other", "port": 9000}]),
        ),
        r(
            "kind",
            json!([{"group": "example.com", "kind": "Thing", "name": "x"}]),
        ),
        r("headless", json!([{"name": "headless", "port": 1883}])),
        r("external", json!([{"name": "external", "port": 1883}])),
        r("badport", json!([{"name": "broker", "port": 1}])),
        r(
            "ok",
            json!([{"name": "broker", "port": 1883}, {"name": "echo", "port": 8080, "weight": 0}]),
        ),
    ];
    let p = plan_gateway(&w, &k, now());
    let rr = |n: &str| cond(&parents(&p, n)[0].conditions, types::RESOLVED_REFS).clone();
    assert_eq!(rr("missing").reason, reasons::BACKEND_NOT_FOUND);
    assert_eq!(rr("cross").reason, reasons::REF_NOT_PERMITTED);
    assert_eq!(rr("kind").reason, reasons::INVALID_KIND);
    assert!(rr("headless").status);
    assert_eq!(rr("external").reason, reasons::UNSUPPORTED_VALUE);
    assert_eq!(rr("badport").reason, reasons::BACKEND_NOT_FOUND);
    assert!(rr("ok").status);
    assert!(cond(&parents(&p, "missing")[0].conditions, types::ACCEPTED).status);
    w.grants.push(
        GrantView::from_value(&json!({
            "metadata": {"namespace": "other", "name": "g"},
            "spec": {"from": [{"group": GATEWAY_GROUP, "kind": "TCPRoute", "namespace": NS}], "to": [{"group": "", "kind": "Service", "name": "remote"}]}
        }))
        .unwrap(),
    );
    w.routes
        .retain(|r| r.meta.key.name == "cross" || r.meta.key.name == "ok");
    w.routes[0].meta.created = DateTime::parse_from_rfc3339("2025-01-01T00:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    let p = plan_gateway(&w, &k, now());
    assert!(rr_of(&p, "cross").status);
    let s = p.snapshot.as_ref().unwrap();
    let cross = s
        .topology
        .routes
        .iter()
        .find(|r| r.name == "cross")
        .unwrap();
    assert_eq!(cross.backends.len(), 1);
    let (kind, bytes) = s.object(&cross.backends[0].endpoints).unwrap();
    assert_eq!(kind, ObjectKind::GwEndpoints);
    let ep: EndpointsIr = serde_json::from_slice(bytes).unwrap();
    assert_eq!(ep.addresses, ["198.51.100.12:9000".parse().unwrap()]);
    let np = &p.provision.as_ref().unwrap().network_policy["spec"]["egress"];
    let egress_ns: Vec<&str> = np
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            e["to"][0]["namespaceSelector"]["matchLabels"][crate::model::NAMESPACE_NAME_LABEL]
                .as_str()
                .unwrap()
        })
        .collect();
    assert!(egress_ns.contains(&"other"));
    assert!(
        np.as_array()
            .unwrap()
            .iter()
            .all(|e| e["ports"][0]["port"] != json!(1883))
    );
    sealed_valid(&p);
}

fn rr_of(p: &GatewayPlan, n: &str) -> Condition {
    cond(&parents(p, n)[0].conditions, types::RESOLVED_REFS).clone()
}

#[test]
fn programmed_needs_an_address_and_an_applied_snapshot() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let p = plan_gateway(&w, &k, now());
    let pr = cond(&p.gateway_status.conditions, types::PROGRAMMED);
    assert_eq!(
        (pr.status, pr.reason.as_str()),
        (false, reasons::ADDRESS_NOT_ASSIGNED)
    );
    assert_eq!(
        cond(&listener(&p, "mqtt").conditions, types::PROGRAMMED).reason,
        reasons::ADDRESS_NOT_ASSIGNED
    );
    w.dataplanes.insert(
        k.clone(),
        DataPlaneObservation {
            addresses: vec![("IPAddress".into(), "203.0.113.5".into())],
            ready_applied: vec![BTreeSet::new()],
            pods: 2,
            ready_pods: 1,
            snapshot_error: None,
            bind_failures: BTreeMap::new(),
            ..DataPlaneObservation::default()
        },
    );
    let p = plan_gateway(&w, &k, now());
    assert_eq!(
        cond(&p.gateway_status.conditions, types::PROGRAMMED).reason,
        reasons::PENDING
    );
    assert_eq!(
        p.gateway_status.addresses,
        [("IPAddress".to_owned(), "203.0.113.5".to_owned())]
    );
    applied(&mut w, &k, &p);
    let p = plan_gateway(&w, &k, now());
    assert!(cond(&p.gateway_status.conditions, types::PROGRAMMED).status);
    assert!(cond(&listener(&p, "mqtt").conditions, types::PROGRAMMED).status);
    w.gateways.get_mut(&k).unwrap().meta.generation = 2;
    let p2 = plan_gateway(&w, &k, now());
    let pr = cond(&p2.gateway_status.conditions, types::PROGRAMMED);
    assert_eq!((pr.status, pr.observed_generation), (false, 2));
}

#[test]
fn ids_are_stable_across_unrelated_changes() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    w.routes = vec![route(
        RouteKindIr::Tls,
        NS,
        "a",
        "2026-03-01T00:00:00Z",
        json!({"parentRefs": [{"name": "gw", "sectionName": "tls"}], "hostnames": ["a.example.com"], "rules": backends("broker", 1883)}),
    )];
    let before = plan_gateway(&w, &k, now());
    let id_of = |p: &GatewayPlan, n: &str| {
        p.snapshot
            .as_ref()
            .unwrap()
            .topology
            .routes
            .iter()
            .find(|r| r.name == n)
            .unwrap()
            .id
    };
    let lid = |p: &GatewayPlan, n: &str| {
        p.snapshot
            .as_ref()
            .unwrap()
            .topology
            .listeners
            .iter()
            .find(|l| l.name == n)
            .unwrap()
            .id
    };
    w.routes.push(route(
        RouteKindIr::Tls,
        NS,
        "older",
        "2025-01-01T00:00:00Z",
        json!({"parentRefs": [{"name": "gw", "sectionName": "tls"}], "hostnames": ["b.example.com"], "rules": backends("broker", 1883)}),
    ));
    let g = w.gateways.get_mut(&k).unwrap();
    g.listeners.insert(0, g.listeners[0].clone());
    g.listeners[0].name = "first".into();
    g.listeners[0].port = 1;
    let after = plan_gateway(&w, &k, now());
    assert_eq!(id_of(&before, "a"), id_of(&after, "a"));
    assert_eq!(lid(&before, "tls"), lid(&after, "tls"));
    assert_eq!(after.snapshot.as_ref().unwrap().topology.listeners.len(), 5);
    let plan_again = plan_gateway(&w, &k, now());
    assert_eq!(plan_again.snapshot, after.snapshot);
    sealed_valid(&after);
}

#[test]
fn broker_policies_and_passthrough() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let t0 = "2026-01-01T00:00:00Z";
    w.routes = vec![
        route(
            RouteKindIr::Tcp,
            NS,
            "echo",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "mqtt"}], "rules": backends("echo", 8080)}),
        ),
        route(
            RouteKindIr::Tls,
            NS,
            "pass",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "pass"}], "hostnames": ["pass.example.com"], "rules": backends("broker", 1883)}),
        ),
    ];
    let policy = |name: &str, kind: &str, target: &str, mqtt: Value| {
        BrokerPolicyView::from_value(&json!({
            "metadata": {"namespace": NS, "name": name, "creationTimestamp": t0},
            "spec": {"targetRefs": [{"group": GATEWAY_GROUP, "kind": kind, "name": target}], "mqtt": mqtt}
        }))
        .unwrap()
    };
    let p = plan_gateway(&w, &k, now());
    let s = p.snapshot.as_ref().unwrap();
    assert!(
        s.topology.routes.iter().all(|r| r.protocol.is_none()),
        "no appProtocol, no policy"
    );
    w.policies = vec![
        policy(
            "p",
            "TCPRoute",
            "echo",
            json!({"rules": [{"name": "t", "action": "Allow", "operations": ["Publish"], "topics": ["t/#"], "clients": null}], "clients": {"denyIds": ["bad"]}}),
        ),
        policy("q", "TLSRoute", "pass", json!({})),
    ];
    let p = plan_gateway(&w, &k, now());
    let s = p.snapshot.as_ref().unwrap();
    let echo = s.topology.routes.iter().find(|r| r.name == "echo").unwrap();
    let Some(ProtocolIr::Mqtt { policy: digest, .. }) = &echo.protocol else {
        panic!("no mqtt on echo");
    };
    let (kind, bytes) = s.object(digest).unwrap();
    assert_eq!(kind, ObjectKind::GwPolicy);
    let GwPolicyIr::Mqtt(ir) = serde_json::from_slice::<GwPolicyIr>(bytes).unwrap();
    assert_eq!(ir.default, PolicyAction::Deny);
    assert_eq!(ir.clients.deny_ids, ["bad"]);
    assert_eq!(ir.rules.len(), 1);
    let pass = s.topology.routes.iter().find(|r| r.name == "pass").unwrap();
    assert!(pass.protocol.is_none());
    sealed_valid(&p);
    w.policies = vec![policy("p", "TCPRoute", "echo", json!({"maxQos": 7}))];
    let p = plan_gateway(&w, &k, now());
    assert!(p.events.iter().any(|e| e.kind == "FastWafBrokerPolicy"));
}

#[test]
fn hostname_intersection() {
    let i = |l: Option<&str>, r: &str| intersect_hostname(l, r);
    assert_eq!(i(None, "a.example.com").as_deref(), Some("a.example.com"));
    assert_eq!(
        i(Some("*.example.com"), "a.b.example.com").as_deref(),
        Some("a.b.example.com")
    );
    assert_eq!(i(Some("*.example.com"), "example.com"), None);
    assert_eq!(
        i(Some("a.example.com"), "*.example.com").as_deref(),
        Some("a.example.com")
    );
    assert_eq!(
        i(Some("*.example.com"), "*.com").as_deref(),
        Some("*.example.com")
    );
    assert_eq!(
        i(Some("*.example.com"), "*.example.com").as_deref(),
        Some("*.example.com")
    );
    assert_eq!(i(Some("a.example.com"), "b.example.com"), None);
    assert_eq!(i(Some("*.example.org"), "a.example.com"), None);
}

#[test]
fn versions_parse() {
    assert_eq!(parse_version("v1.7.1"), Some((1, 7, 1)));
    assert_eq!(parse_version("v1.6.0-rc.1"), Some((1, 6, 0)));
    assert_eq!(parse_version("1.6"), Some((1, 6, 0)));
    assert_eq!(parse_version("x"), None);
}

#[test]
fn route_ids_follow_age_and_listener_ids_follow_port_and_protocol() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let tls = |name: &str, created: &str| {
        route(
            RouteKindIr::Tls,
            NS,
            name,
            created,
            json!({"parentRefs": [{"name": "gw", "sectionName": "tls"}], "hostnames": ["a.example.com"], "rules": backends("broker", 1883)}),
        )
    };
    w.routes = vec![
        tls("young", "2026-06-01T00:00:00Z"),
        tls("b-same-second", "2026-01-01T00:00:00Z"),
        tls("a-same-second", "2026-01-01T00:00:00Z"),
        tls("old", "2019-01-01T00:00:00Z"),
    ];
    let p = plan_gateway(&w, &k, now());
    let s = p.snapshot.as_ref().unwrap();
    let id = |n: &str| s.topology.routes.iter().find(|r| r.name == n).unwrap().id.0;
    assert!(id("old") < id("a-same-second"));
    assert!(id("a-same-second") < id("b-same-second"));
    assert!(id("b-same-second") < id("young"));
    let young = id("young");
    w.routes.retain(|r| r.meta.key.name != "b-same-second");
    let p2 = plan_gateway(&w, &k, now());
    let s2 = p2.snapshot.as_ref().unwrap();
    assert_eq!(
        s2.topology
            .routes
            .iter()
            .find(|r| r.name == "young")
            .unwrap()
            .id
            .0,
        young
    );
    sealed_valid(&p);

    let before = s
        .topology
        .listeners
        .iter()
        .find(|l| l.name == "tls")
        .unwrap()
        .id;
    assert_eq!(
        before,
        hostname_listener_id(8883, L4Protocol::Tls, hostname_slot("*.example.com"))
    );
    w.gateways.get_mut(&k).unwrap().listeners[1].name = "renamed".into();
    for r in &mut w.routes {
        r.parent_refs[0].section_name = Some("renamed".into());
    }
    let p3 = plan_gateway(&w, &k, now());
    let s3 = p3.snapshot.as_ref().unwrap();
    assert_eq!(
        s3.topology
            .listeners
            .iter()
            .find(|l| l.name == "renamed")
            .unwrap()
            .id,
        before
    );
    assert_ne!(
        listener_id(1883, Some(L4Protocol::Tcp)),
        listener_id(1883, Some(L4Protocol::Udp))
    );
}

#[test]
fn manifests_list_only_referenced_objects() {
    let mut w = world();
    let k = add_gateway(
        &mut w,
        gateway(
            "gw",
            1,
            json!([
                {"name": "mqtt", "port": 1883, "protocol": "TCP"},
                {"name": "tls", "port": 8883, "protocol": "TLS", "tls": {"certificateRefs": [{"name": "cert"}]}},
                {"name": "shadow", "port": 8883, "protocol": "TLS", "hostname": "b.example.com", "tls": {"certificateRefs": [{"name": "cert"}]}},
                {"name": "bad", "port": 8884, "protocol": "TLS", "tls": {"certificateRefs": [{"name": "mismatch"}]}}
            ]),
        ),
    );
    let t0 = "2026-01-01T00:00:00Z";
    w.routes = vec![
        route(
            RouteKindIr::Tcp,
            NS,
            "winner",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "mqtt"}], "rules": backends("broker", 1883)}),
        ),
        route(
            RouteKindIr::Tcp,
            NS,
            "loser",
            "2026-02-01T00:00:00Z",
            json!({"parentRefs": [{"name": "gw", "sectionName": "mqtt"}], "rules": backends("echo", 8080)}),
        ),
        route(
            RouteKindIr::Tls,
            NS,
            "on-shadow",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "shadow"}], "hostnames": ["b.example.com"], "rules": backends("echo", 8080)}),
        ),
    ];
    let p = plan_gateway(&w, &k, now());
    let s = p.snapshot.as_ref().unwrap();
    let mut referenced = BTreeSet::from([s.settings_digest, s.topology_digest]);
    for l in &s.topology.listeners {
        if let Some(t) = &l.tls {
            referenced.extend(t.certificates.iter().copied());
            referenced.extend(t.client_ca);
        }
    }
    for r in &s.topology.routes {
        referenced.extend(r.backends.iter().map(|b| b.endpoints));
        if let Some(ProtocolIr::Mqtt { policy, .. }) = &r.protocol {
            referenced.insert(*policy);
        }
    }
    assert_eq!(s.object_digests(), referenced);
    let kinds: Vec<ObjectKind> = s
        .object_digests()
        .iter()
        .map(|d| s.object(d).unwrap().0)
        .collect();
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == ObjectKind::GwEndpoints)
            .count(),
        2,
        "broker (winner) and echo (on-shadow, a second TLS listener on 8883); not loser's"
    );
    assert_eq!(
        kinds
            .iter()
            .filter(|k| **k == ObjectKind::GwTlsCert)
            .count(),
        1
    );
}

#[test]
fn bind_failures_make_the_listener_not_programmed() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let p = plan_gateway(&w, &k, now());
    applied(&mut w, &k, &p);
    w.dataplanes.get_mut(&k).unwrap().bind_failures.insert(
        listener_id(1883, Some(L4Protocol::Tcp)),
        "pod-a: address in use".into(),
    );
    let p = plan_gateway(&w, &k, now());
    let mqtt = cond(&listener(&p, "mqtt").conditions, types::PROGRAMMED);
    assert!(!mqtt.status);
    assert!(mqtt.message.contains("address in use"));
    assert!(cond(&listener(&p, "udp").conditions, types::PROGRAMMED).status);
    assert!(cond(&p.gateway_status.conditions, types::PROGRAMMED).status);
}

#[test]
fn tls_listeners_share_a_port_by_hostname() {
    let mut w = world();
    let listeners = |extra: bool| {
        let mut v = vec![
            json!({"name": "a", "port": 443, "protocol": "TLS", "hostname": "a.example.com", "tls": {"certificateRefs": [{"name": "cert"}]}}),
            json!({"name": "b", "port": 443, "protocol": "TLS", "hostname": "b.example.com", "tls": {"mode": "Passthrough"}}),
            json!({"name": "any", "port": 443, "protocol": "TLS", "tls": {"certificateRefs": [{"name": "cert"}]}}),
            json!({"name": "tcp1", "port": 1883, "protocol": "TCP"}),
            json!({"name": "tcp2", "port": 1883, "protocol": "TCP", "hostname": "x.example.com"}),
        ];
        if extra {
            v.push(json!({"name": "c", "port": 443, "protocol": "TLS", "hostname": "c.example.com", "tls": {"certificateRefs": [{"name": "cert"}]}}));
        }
        Value::Array(v)
    };
    let k = add_gateway(&mut w, gateway("gw", 1, listeners(false)));
    let t0 = "2026-01-01T00:00:00Z";
    w.routes = vec![
        route(
            RouteKindIr::Tls,
            NS,
            "on-port",
            t0,
            json!({"parentRefs": [{"name": "gw", "port": 443}], "hostnames": ["a.example.com", "b.example.com"], "rules": backends("echo", 8080)}),
        ),
        route(
            RouteKindIr::Tls,
            NS,
            "on-any",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "any"}], "hostnames": ["z.example.com"], "rules": backends("echo", 8080)}),
        ),
    ];
    let p = plan_gateway(&w, &k, now());
    let s = p.snapshot.as_ref().unwrap();
    let ids: BTreeMap<&str, ListenerId> = s
        .topology
        .listeners
        .iter()
        .map(|l| (l.name.as_str(), l.id))
        .collect();
    assert_eq!(
        ids.keys().copied().collect::<Vec<_>>(),
        ["a", "any", "b", "tcp1"],
        "every valid TLS listener of 443 is in the snapshot; tcp2 is shadowed"
    );
    assert_eq!(ids["any"], listener_id(443, Some(L4Protocol::Tls)));
    assert_eq!(
        ids["a"],
        hostname_listener_id(443, L4Protocol::Tls, hostname_slot("a.example.com"))
    );
    assert_ne!(ids["a"], ids["b"]);
    assert!(ids.values().all(|id| id.0 & 0xffff != 0));
    sealed_valid(&p);
    let on_port: Vec<&RouteIr> = s
        .topology
        .routes
        .iter()
        .filter(|r| r.name == "on-port")
        .collect();
    assert_eq!(on_port.len(), 2, "one entry per TLS mode");
    let listeners_of = |r: &RouteIr| r.listeners.iter().copied().collect::<BTreeSet<_>>();
    assert_eq!(
        listeners_of(on_port[0]),
        BTreeSet::from([ids["a"], ids["any"]]),
        "a listener without a hostname takes every route hostname"
    );
    assert_eq!(listeners_of(on_port[1]), BTreeSet::from([ids["b"]]));
    assert!(
        on_port.iter().all(|r| r.protocol.is_none()),
        "no policy and no appProtocol"
    );
    applied(&mut w, &k, &p);
    let p = plan_gateway(&w, &k, now());
    for name in ["a", "b", "any"] {
        assert!(
            cond(&listener(&p, name).conditions, types::PROGRAMMED).status,
            "{name} programmed"
        );
    }
    let tcp2 = cond(&listener(&p, "tcp2").conditions, types::PROGRAMMED);
    assert!(
        !tcp2.status
            && tcp2
                .message
                .contains("only HTTP, HTTPS and TLS listeners can share a port")
    );
    let ports = p.provision.as_ref().unwrap();
    let service_ports = ports.service["spec"]["ports"].as_array().unwrap();
    assert_eq!(
        service_ports.iter().filter(|sp| sp["port"] == 443).count(),
        1,
        "one Service port for the shared listener port"
    );

    w.gateways.get_mut(&k).unwrap().listeners = gateway("gw", 2, listeners(true)).listeners;
    let p2 = plan_gateway(&w, &k, now());
    let s2 = p2.snapshot.as_ref().unwrap();
    for l in &s2.topology.listeners {
        if let Some(id) = ids.get(l.name.as_str()) {
            assert_eq!(
                l.id, *id,
                "{} keeps its id when a listener is added",
                l.name
            );
        }
    }
    sealed_valid(&p2);
}

#[test]
fn unresolved_backends_keep_their_weight_with_no_address() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    w.routes = vec![route(
        RouteKindIr::Tcp,
        NS,
        "split",
        "2026-01-01T00:00:00Z",
        json!({"parentRefs": [{"name": "gw", "sectionName": "mqtt"}], "rules": [{"backendRefs": [
            {"name": "echo", "port": 8080, "weight": 1},
            {"name": "missing", "port": 8080, "weight": 3},
            {"name": "echo", "port": 9999, "weight": 2}
        ]}]}),
    )];
    let p = plan_gateway(&w, &k, now());
    assert_eq!(rr_of(&p, "split").reason, reasons::BACKEND_NOT_FOUND);
    let s = p.snapshot.as_ref().unwrap();
    let r = &s.topology.routes[0];
    let seen: Vec<(String, u16, u32, usize)> = r
        .backends
        .iter()
        .map(|b| {
            let (kind, bytes) = s.object(&b.endpoints).unwrap();
            assert_eq!(kind, ObjectKind::GwEndpoints);
            let e: EndpointsIr = serde_json::from_slice(bytes).unwrap();
            (e.service.name, e.port, b.weight, e.addresses.len())
        })
        .collect();
    assert_eq!(
        seen,
        [
            ("echo".to_owned(), 8080, 1, 1),
            ("missing".to_owned(), 8080, 3, 0),
            ("echo".to_owned(), 9999, 2, 0),
        ],
        "invalid references stay with their weight and no address"
    );
    let egress = p.provision.as_ref().unwrap().network_policy["spec"]["egress"]
        .as_array()
        .unwrap()
        .len();
    assert_eq!(egress, 1, "egress only to the resolved Service");
    sealed_valid(&p);
}

#[test]
fn configured_proxy_limits_reach_every_listener_and_the_udp_settings() {
    let mut w = world();
    w.dataplane.listener_limits.max_connections = 20_000;
    w.dataplane.listener_limits.max_connections_per_source = 5_000;
    w.dataplane.udp.max_sessions_per_source = 2_500;
    w.dataplane.udp.idle_ms = 120_000;
    assert!(w.dataplane.limit_problems().is_empty());
    let key = tcp_gateway(&mut w);
    let p = plan_gateway(&w, &key, now());
    let s = p.snapshot.as_ref().unwrap();
    assert!(s.topology.listeners.len() >= 2);
    for l in &s.topology.listeners {
        assert_eq!(l.limits.max_connections, 20_000, "{}", l.name);
        assert_eq!(l.limits.max_connections_per_source, 5_000, "{}", l.name);
    }
    assert_eq!(s.settings.udp.max_sessions_per_source, 2_500);
    assert_eq!(s.settings.udp.idle_ms, 120_000);
    assert_eq!(s.settings.udp.max_sessions, 10_000);
    sealed_valid(&p);
    let mut d = world();
    let dk = tcp_gateway(&mut d);
    let default = plan_gateway(&d, &dk, now());
    let ds = default.snapshot.as_ref().unwrap();
    assert_eq!(
        ds.topology.listeners[0].limits.max_connections_per_source,
        256
    );
    assert_eq!(ds.settings.udp.max_sessions_per_source, 64);
    assert_ne!(ds.topology_digest, s.topology_digest);
}

#[test]
fn proxy_limits_out_of_bounds_are_reported() {
    let mut t = DataPlaneTemplate::default();
    assert!(t.limit_problems().is_empty());
    t.listener_limits.max_connections = 0;
    t.udp.max_sessions_per_source = t.udp.max_sessions + 1;
    t.udp.idle_ms = 500;
    let p = t.limit_problems();
    assert_eq!(p.len(), 4, "{p:?}");
    t.listener_limits.max_connections = fastwaf_gw_model::ir::MAX_LISTENER_CONNECTIONS + 1;
    assert!(
        t.limit_problems()
            .iter()
            .any(|m| m.contains("maxConnections above"))
    );
}

fn at(s: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(s).unwrap().with_timezone(&Utc)
}

fn listener_override(
    name: &str,
    section: &str,
    mode: &str,
    created: &str,
    expires: &str,
    reason: &str,
) -> ListenerOverrideView {
    ListenerOverrideView::from_value(&json!({
        "metadata": {"namespace": NS, "name": name, "generation": 1, "creationTimestamp": created},
        "spec": {
            "targetRef": {"group": GATEWAY_GROUP, "kind": "Gateway", "name": "gw", "sectionName": section},
            "mode": mode,
            "expiresAt": expires,
            "reason": reason
        }
    }))
    .unwrap()
}

fn listener_policy(
    name: &str,
    created: &str,
    targets: Value,
    limits: Value,
    udp: Value,
) -> ListenerPolicyView {
    let mut spec = json!({"targetRefs": targets});
    if !limits.is_null() {
        spec["limits"] = limits;
    }
    if !udp.is_null() {
        spec["udp"] = udp;
    }
    ListenerPolicyView::from_value(&json!({
        "metadata": {"namespace": NS, "name": name, "generation": 3, "creationTimestamp": created},
        "spec": spec
    }))
    .unwrap()
}

fn policy_condition(
    w: &GwWorld,
    plans: &[&GatewayPlan],
    now: DateTime<Utc>,
    kind: PolicyKind,
    name: &str,
) -> Condition {
    let all = plan_policy_statuses(w, plans.iter().copied(), now);
    let (_, _, patch) = all
        .iter()
        .find(|(k, n, _)| *k == kind && n.name == name)
        .unwrap_or_else(|| panic!("no status for {name}"));
    cond(&patch.conditions, types::ACCEPTED).clone()
}

fn topo_listener<'a>(p: &'a GatewayPlan, name: &str) -> &'a ListenerIr {
    p.snapshot
        .as_ref()
        .unwrap()
        .topology
        .listeners
        .iter()
        .find(|l| l.name == name)
        .unwrap()
}

#[test]
fn overrides_set_the_listener_mode_until_they_expire() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let created = "2026-12-18T00:00:00Z";
    w.overrides = vec![listener_override(
        "obs",
        "mqtt",
        "Observe",
        created,
        "2026-12-20T00:00:00Z",
        "broker migration",
    )];
    let p = plan_gateway(&w, &k, now());
    let l = topo_listener(&p, "mqtt");
    assert_eq!(l.mode, ListenerMode::Observe);
    assert_eq!(
        l.override_until,
        Some(at("2026-12-20T00:00:00Z").timestamp())
    );
    assert_eq!(topo_listener(&p, "tls").mode, ListenerMode::Enforce);
    let o = cond(&listener(&p, "mqtt").conditions, types::OVERRIDE);
    assert!(o.status);
    assert_eq!(o.reason, reasons::OVERRIDE_ACTIVE);
    assert!(
        o.message
            .contains("Observe mode until 2026-12-20T00:00:00Z")
    );
    assert!(find(&listener(&p, "tls").conditions, types::OVERRIDE).is_none());
    assert!(p.events.iter().any(|e| e.warning
        && e.kind == "Gateway"
        && e.reason == "ListenerOverride"
        && e.note.contains("broker migration")));
    sealed_valid(&p);
    assert_eq!(
        crate::metrics::override_series([(&k, &p)]),
        [("app/gw".to_owned(), "mqtt".to_owned(), "OBSERVE")]
    );
    let c = policy_condition(&w, &[&p], now(), PolicyKind::Override, "obs");
    assert!(c.status, "{c:?}");
    assert_eq!(c.observed_generation, 1);

    let later = at("2026-12-21T00:00:00Z");
    let p = plan_gateway(&w, &k, later);
    assert_eq!(topo_listener(&p, "mqtt").mode, ListenerMode::Enforce);
    assert_eq!(topo_listener(&p, "mqtt").override_until, None);
    assert!(find(&listener(&p, "mqtt").conditions, types::OVERRIDE).is_none());
    assert!(
        p.events
            .iter()
            .any(|e| e.kind == "FastWafListenerOverride" && e.reason == "OverrideExpired")
    );
    let c = policy_condition(&w, &[&p], later, PolicyKind::Override, "obs");
    assert_eq!((c.status, c.reason.as_str()), (false, reasons::EXPIRED));
    assert!(crate::metrics::override_series([(&k, &p)]).is_empty());
}

#[test]
fn overrides_are_checked_and_the_oldest_wins() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let t0 = "2026-12-18T00:00:00Z";
    let t1 = "2026-12-18T01:00:00Z";
    let soon = "2026-12-20T00:00:00Z";
    w.overrides = vec![
        listener_override("late", "mqtt", "Passthrough", t1, soon, "second"),
        listener_override("first", "mqtt", "Observe", t0, soon, "first"),
        listener_override(
            "far",
            "tls",
            "Observe",
            t0,
            "2026-12-25T00:00:01Z",
            "too long",
        ),
        listener_override("blank", "tls", "Observe", t0, soon, "   "),
        listener_override("missing", "nope", "Observe", t0, soon, "x"),
        listener_override("udp", "udp", "Passthrough", t0, soon, "udp bypass"),
        listener_override("mode", "pass", "Enforce", t0, soon, "x"),
    ];
    let mut other = listener_override("elsewhere", "mqtt", "Observe", t0, soon, "x");
    other.meta.key.namespace = "other".into();
    w.overrides.push(other);
    let p = plan_gateway(&w, &k, now());
    assert_eq!(topo_listener(&p, "mqtt").mode, ListenerMode::Observe);
    assert_eq!(topo_listener(&p, "tls").mode, ListenerMode::Enforce);
    assert_eq!(topo_listener(&p, "udp").mode, ListenerMode::Passthrough);
    assert_eq!(topo_listener(&p, "pass").mode, ListenerMode::Enforce);
    sealed_valid(&p);
    let c = |name: &str| policy_condition(&w, &[&p], now(), PolicyKind::Override, name);
    assert!(c("first").status);
    assert!(c("udp").status);
    let late = c("late");
    assert_eq!(
        (late.status, late.reason.as_str()),
        (false, reasons::CONFLICTED)
    );
    assert!(late.message.contains("app/first"), "{late:?}");
    let far = c("far");
    assert_eq!((far.status, far.reason.as_str()), (false, reasons::INVALID));
    assert!(far.message.contains("more than 7 days"), "{far:?}");
    assert_eq!(c("blank").reason, reasons::INVALID);
    assert_eq!(c("mode").reason, reasons::INVALID);
    assert_eq!(c("missing").reason, reasons::TARGET_NOT_FOUND);
    assert_eq!(c("elsewhere").reason, reasons::TARGET_NOT_FOUND);
    let exactly_seven = listener_override(
        "seven",
        "tls",
        "Observe",
        t0,
        "2026-12-25T00:00:00Z",
        "edge",
    );
    assert!(override_window(&exactly_seven, now()).is_ok());
}

#[test]
fn listener_policies_set_limits_per_gateway_and_listener() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let t0 = "2026-12-01T00:00:00Z";
    let t1 = "2026-12-02T00:00:00Z";
    let gw_ref = json!([{"group": GATEWAY_GROUP, "kind": "Gateway", "name": "gw"}]);
    let section = |s: &str| json!([{"group": GATEWAY_GROUP, "kind": "Gateway", "name": "gw", "sectionName": s}]);
    w.listener_policies = vec![
        listener_policy(
            "all",
            t0,
            gw_ref.clone(),
            json!({"maxConnections": 5000, "denyCIDRs": ["203.0.113.0/24"]}),
            json!({"maxSessions": 100, "maxSessionsPerSource": 10}),
        ),
        listener_policy(
            "mqtt",
            t0,
            section("mqtt"),
            json!({"maxConnectionsPerSource": 20, "connectionRatePerSource": {"requests": 10, "period": "1s"}, "idleTimeout": "1m"}),
            Value::Null,
        ),
        listener_policy(
            "udp",
            t0,
            section("udp"),
            Value::Null,
            json!({"idleTimeout": "5s", "replyRatio": 2}),
        ),
        listener_policy(
            "later",
            t1,
            gw_ref.clone(),
            json!({"maxConnections": 1}),
            Value::Null,
        ),
        listener_policy(
            "places",
            t0,
            section("tls"),
            json!({"sourceRules": [
                {"name": "home", "notCountries": ["ZZ", "UA"], "action": "Block"},
                {"name": "hosting", "asns": [64500, 64496], "action": "Log"}
            ]}),
            Value::Null,
        ),
        listener_policy(
            "missing",
            t0,
            section("nope"),
            json!({"maxConnections": 1}),
            Value::Null,
        ),
    ];
    let p = plan_gateway(&w, &k, now());
    let mqtt = &topo_listener(&p, "mqtt").limits;
    assert_eq!(mqtt.max_connections, 5000);
    assert_eq!(mqtt.max_connections_per_source, 20);
    assert_eq!(mqtt.idle_timeout_ms, 60_000);
    assert_eq!(
        mqtt.deny_cidrs,
        ["203.0.113.0/24".parse::<ipnet::IpNet>().unwrap()]
    );
    let rate = mqtt.conn_rate_per_source.as_ref().unwrap();
    assert_eq!((rate.requests, rate.period_ms, rate.burst), (10, 1000, 10));
    assert_eq!(mqtt.udp, None, "udp settings only on UDP listeners");
    let tls = &topo_listener(&p, "tls").limits;
    assert_eq!(
        json!(tls.source_rules),
        json!([
            {"name": "home", "notCountries": ["UA", "ZZ"], "block": true},
            {"name": "hosting", "asns": [64496, 64500], "block": false}
        ])
    );
    let places = policy_condition(&w, &[&p], now(), PolicyKind::Listener, "places");
    assert!(places.status, "{places:?}");
    for what in ["geo.countryDatabase", "geo.networkDatabase"] {
        assert!(places.message.contains(what), "{places:?}");
    }
    assert_eq!(
        (tls.max_connections, tls.max_connections_per_source),
        (5000, 256)
    );
    let udp = topo_listener(&p, "udp").limits.udp.as_ref().unwrap();
    assert_eq!(
        (
            udp.max_sessions,
            udp.max_sessions_per_source,
            udp.idle_ms,
            udp.reply_ratio
        ),
        (100, 10, 5000, 2)
    );
    assert_eq!(udp.max_datagram, w.dataplane.udp.max_datagram);
    sealed_valid(&p);
    let c = |name: &str| policy_condition(&w, &[&p], now(), PolicyKind::Listener, name);
    assert!(c("all").status);
    assert!(c("mqtt").status);
    assert!(c("udp").status);
    assert_eq!(c("all").observed_generation, 3);
    assert_eq!(c("later").reason, reasons::CONFLICTED);
    assert_eq!(c("missing").reason, reasons::TARGET_NOT_FOUND);

    w.listener_policies[1] = listener_policy(
        "mqtt",
        t0,
        section("mqtt"),
        json!({"maxConnectionsPerSource": 6000}),
        Value::Null,
    );
    let p = plan_gateway(&w, &k, now());
    let mqtt = &topo_listener(&p, "mqtt").limits;
    assert_eq!(
        (mqtt.max_connections, mqtt.max_connections_per_source),
        (5000, 256),
        "an invalid listener policy is not applied; the Gateway policy still is"
    );
    let bad = policy_condition(&w, &[&p], now(), PolicyKind::Listener, "mqtt");
    assert_eq!((bad.status, bad.reason.as_str()), (false, reasons::INVALID));
    assert!(bad.message.contains("maxConnectionsPerSource"), "{bad:?}");
    sealed_valid(&p);

    let none = plan_policy_statuses(&w, std::iter::empty(), now());
    assert!(
        none.iter()
            .all(|(_, _, s)| s.conditions[0].reason == reasons::TARGET_NOT_FOUND)
    );
}

#[test]
fn listener_policies_on_a_shared_tls_port_name_the_first_listener() {
    let mut w = world();
    let k = add_gateway(
        &mut w,
        gateway(
            "gw",
            1,
            json!([
                {"name": "a", "port": 8883, "protocol": "TLS", "hostname": "a.example.com", "tls": {"certificateRefs": [{"name": "cert"}]}},
                {"name": "b", "port": 8883, "protocol": "TLS", "hostname": "b.example.com", "tls": {"certificateRefs": [{"name": "cert"}]}}
            ]),
        ),
    );
    let p0 = plan_gateway(&w, &k, now());
    let ids: Vec<(String, u32)> = p0
        .snapshot
        .as_ref()
        .unwrap()
        .topology
        .listeners
        .iter()
        .map(|l| (l.name.clone(), l.id.0))
        .collect();
    let first = ids.iter().min_by_key(|(_, id)| *id).unwrap().0.clone();
    let second = ids.iter().find(|(n, _)| *n != first).unwrap().0.clone();
    w.listener_policies = vec![listener_policy(
        "lp",
        "2026-12-01T00:00:00Z",
        json!([{"group": GATEWAY_GROUP, "kind": "Gateway", "name": "gw", "sectionName": second}]),
        json!({"allowCIDRs": ["198.51.100.0/24"]}),
        Value::Null,
    )];
    let p = plan_gateway(&w, &k, now());
    let c = policy_condition(&w, &[&p], now(), PolicyKind::Listener, "lp");
    assert!(c.status);
    assert!(
        c.message.contains(&format!("shared with listener {first}")),
        "{c:?}"
    );
    sealed_valid(&p);
}

#[test]
fn broker_policies_report_status_and_fail_closed() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let t0 = "2026-01-01T00:00:00Z";
    let t1 = "2026-01-02T00:00:00Z";
    w.routes = vec![
        route(
            RouteKindIr::Tcp,
            NS,
            "echo",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "mqtt"}], "rules": backends("echo", 8080)}),
        ),
        route(
            RouteKindIr::Tls,
            NS,
            "pass",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "pass"}], "hostnames": ["pass.example.com"], "rules": backends("broker", 1883)}),
        ),
        route(
            RouteKindIr::Tls,
            NS,
            "tls",
            t0,
            json!({"parentRefs": [{"name": "gw", "sectionName": "tls"}], "hostnames": ["m.example.com"], "rules": backends("broker", 1883)}),
        ),
    ];
    let policy = |name: &str, created: &str, kind: &str, target: &str, mqtt: Value| {
        BrokerPolicyView::from_value(&json!({
            "metadata": {"namespace": NS, "name": name, "generation": 2, "creationTimestamp": created},
            "spec": {"targetRefs": [{"group": GATEWAY_GROUP, "kind": kind, "name": target}], "mqtt": mqtt}
        }))
        .unwrap()
    };
    let rate = json!({"rateLimits": [
        {"name": "a", "key": "ClientID", "requests": 5, "period": "1s"},
        {"name": "b", "key": "ClientIP", "requests": 7, "period": "1s", "burst": 0}
    ]});
    w.policies = vec![
        policy("p1", t0, "TCPRoute", "echo", rate),
        policy("p2", t1, "TCPRoute", "echo", json!({})),
        policy("q", t0, "TLSRoute", "pass", json!({})),
        policy("r", t0, "TCPRoute", "gone", json!({})),
    ];
    let p = plan_gateway(&w, &k, now());
    let s = p.snapshot.as_ref().unwrap();
    let mqtt_policy_of = |s: &GatewaySnapshotInput, name: &str| {
        let r = s.topology.routes.iter().find(|r| r.name == name).unwrap();
        let Some(ProtocolIr::Mqtt { policy: d, .. }) = &r.protocol else {
            return None;
        };
        let (_, bytes) = s.object(d).unwrap();
        let GwPolicyIr::Mqtt(ir) = serde_json::from_slice::<GwPolicyIr>(bytes).unwrap();
        Some(ir)
    };
    let ir = mqtt_policy_of(s, "echo").unwrap();
    assert_eq!(
        ir.rate_limits.iter().map(|r| r.burst).collect::<Vec<_>>(),
        [5, 7],
        "a missing or zero burst takes the request count"
    );
    let tls = mqtt_policy_of(s, "tls").unwrap();
    assert_eq!(
        tls.default,
        PolicyAction::Allow,
        "appProtocol mqtt without a policy"
    );
    sealed_valid(&p);
    let attached = cond(&parents(&p, "echo")[0].conditions, types::POLICY_ATTACHED);
    assert_eq!(
        (attached.status, attached.reason.as_str()),
        (true, reasons::ATTACHED)
    );
    let by_app = cond(&parents(&p, "tls")[0].conditions, types::POLICY_ATTACHED);
    assert_eq!(
        (by_app.status, by_app.reason.as_str()),
        (false, reasons::APP_PROTOCOL)
    );
    assert!(find(&parents(&p, "pass")[0].conditions, types::POLICY_ATTACHED).is_none());
    let c = |w: &GwWorld, p: &GatewayPlan, name: &str| {
        policy_condition(w, &[p], now(), PolicyKind::Broker, name)
    };
    assert!(c(&w, &p, "p1").status);
    assert_eq!(c(&w, &p, "p2").reason, reasons::CONFLICTED);
    assert_eq!(c(&w, &p, "q").reason, reasons::NOT_INSPECTABLE);
    assert_eq!(c(&w, &p, "r").reason, reasons::TARGET_NOT_FOUND);

    w.policies[0] = policy(
        "p1",
        t0,
        "TCPRoute",
        "echo",
        json!({"default": "Allow", "rules": [{"name": "x", "action": "Allow", "operations": ["Publish"], "topics": ["a/#/b"]}]}),
    );
    let p = plan_gateway(&w, &k, now());
    let ir = mqtt_policy_of(p.snapshot.as_ref().unwrap(), "echo").unwrap();
    assert_eq!(
        ir.default,
        PolicyAction::Deny,
        "an invalid policy fails closed"
    );
    assert!(ir.rules.is_empty());
    sealed_valid(&p);
    let bad = c(&w, &p, "p1");
    assert_eq!((bad.status, bad.reason.as_str()), (false, reasons::INVALID));
    assert!(bad.message.contains("/rules/0/topics/0"), "{bad:?}");
    let attached = cond(&parents(&p, "echo")[0].conditions, types::POLICY_ATTACHED);
    assert_eq!(
        (attached.status, attached.reason.as_str()),
        (false, reasons::INVALID)
    );
    assert!(
        p.events
            .iter()
            .any(|e| e.kind == "FastWafBrokerPolicy" && e.reason == "Invalid")
    );
}

fn tcp_only(w: &mut GwWorld, name: &str) -> NsName {
    add_gateway(
        w,
        gateway(
            name,
            1,
            json!([{"name": "mqtt", "port": 1883, "protocol": "TCP", "allowedRoutes": {"namespaces": {"from": "All"}}}]),
        ),
    )
}

#[test]
fn gateways_are_accepted_only_in_admitted_namespaces_and_up_to_the_cap() {
    let mut w = world();
    w.namespaces.insert("plain".into(), BTreeMap::new());
    let outside = add_gateway(
        &mut w,
        GatewayView::from_value(&json!({
            "metadata": {"namespace": "plain", "name": "gw", "uid": "uid-p", "generation": 1},
            "spec": {"gatewayClassName": "fastwaf", "listeners": [{"name": "mqtt", "port": 1883, "protocol": "TCP"}]}
        }))
        .unwrap(),
    );
    let p = plan_gateway(&w, &outside, now());
    let a = cond(&p.gateway_status.conditions, types::ACCEPTED);
    assert!(!a.status);
    assert_eq!(a.reason, reasons::NAMESPACE_NOT_ALLOWED);
    assert!(
        a.message
            .contains("fastwaf.franshub.io/gateway-class=fastwaf"),
        "{}",
        a.message
    );
    assert!(p.provision.is_none() && p.snapshot.is_none());
    w.dataplane.tenancy.namespaces = vec!["plain".into()];
    assert!(
        cond(
            &plan_gateway(&w, &outside, now()).gateway_status.conditions,
            types::ACCEPTED
        )
        .status
    );

    let mut w = world();
    w.dataplane.tenancy.max_gateways_per_namespace = 2;
    let keys: Vec<NsName> = ["a", "b", "c"]
        .iter()
        .map(|n| tcp_only(&mut w, n))
        .collect();
    let accepted: Vec<(bool, String)> = keys
        .iter()
        .map(|k| {
            let p = plan_gateway(&w, k, now());
            let c = cond(&p.gateway_status.conditions, types::ACCEPTED).clone();
            (c.status, c.reason)
        })
        .collect();
    assert_eq!(
        accepted,
        vec![
            (true, reasons::ACCEPTED.to_owned()),
            (true, reasons::ACCEPTED.to_owned()),
            (false, reasons::LIMIT_EXCEEDED.to_owned())
        ]
    );
}

fn many_routes(w: &mut GwWorld, ns: &str, n: usize, refs: usize) {
    for i in 0..n {
        let backend_refs: Vec<Value> = (0..refs)
            .map(|j| json!({"name": format!("missing-{i}-{j}"), "port": 1883}))
            .collect();
        w.routes.push(route(
            RouteKindIr::Tcp,
            ns,
            &format!("r-{i:03}"),
            &format!("2026-01-01T00:{:02}:{:02}Z", i / 60, i % 60),
            json!({"parentRefs": [{"name": "gw", "namespace": NS}], "rules": [{"backendRefs": backend_refs}]}),
        ));
    }
}

#[test]
fn route_budgets_reject_the_youngest_routes_and_the_rest_still_builds() {
    let mut w = world();
    w.dataplane.tenancy.max_routes_per_namespace = 3;
    w.dataplane.tenancy.max_backend_refs_per_route = 4;
    let k = tcp_only(&mut w, "gw");
    many_routes(&mut w, "other", 5, 1);
    w.routes.push(route(
        RouteKindIr::Tcp,
        NS,
        "wide",
        "2025-12-31T00:00:00Z",
        json!({"parentRefs": [{"name": "gw"}], "rules": [{"backendRefs": (0..5).map(|j| json!({"name": format!("b{j}"), "port": 1})).collect::<Vec<_>>()}]}),
    ));
    w.routes.push(route(
        RouteKindIr::Tcp,
        NS,
        "own",
        "2026-02-01T00:00:00Z",
        json!({"parentRefs": [{"name": "gw"}], "rules": [{"backendRefs": [{"name": "broker", "port": 1883}]}]}),
    ));
    let p = plan_gateway(&w, &k, now());
    let accepted = |n: &str| cond(&parents(&p, n)[0].conditions, types::ACCEPTED).clone();
    for i in 0..3 {
        assert!(accepted(&format!("r-{i:03}")).status, "r-{i:03}");
    }
    for i in 3..5 {
        let c = accepted(&format!("r-{i:03}"));
        assert!(!c.status);
        assert_eq!(c.reason, reasons::LIMIT_EXCEEDED);
        assert!(
            c.message.contains("namespace other already has 3"),
            "{}",
            c.message
        );
    }
    let wide = accepted("wide");
    assert_eq!(wide.reason, reasons::LIMIT_EXCEEDED);
    assert!(wide.message.contains("5 backendRefs"), "{}", wide.message);
    assert!(accepted("own").status, "another namespace keeps its budget");
    assert_eq!(listener(&p, "mqtt").attached_routes, 4);
    let s = p
        .snapshot
        .as_ref()
        .expect("the rest of the snapshot builds");
    assert_eq!(
        s.topology.routes.len(),
        1,
        "a TCP listener carries the oldest route"
    );
    sealed_valid(&p);

    let mut w = world();
    w.dataplane.tenancy.max_routes_per_namespace = 10_000;
    w.dataplane.tenancy.max_snapshot_objects = 40;
    let k = tcp_only(&mut w, "gw");
    many_routes(&mut w, "other", 30, 3);
    let p = plan_gateway(&w, &k, now());
    let admitted = (0..30)
        .filter(|i| {
            cond(
                &parents(&p, &format!("r-{i:03}"))[0].conditions,
                types::ACCEPTED,
            )
            .status
        })
        .count();
    assert_eq!(admitted, 9, "(40 - 2) / (3 + 1) routes fit");
    let last = cond(&parents(&p, "r-029")[0].conditions, types::ACCEPTED);
    assert!(
        last.message.contains("more than 40 snapshot objects"),
        "{}",
        last.message
    );
    assert!(p.snapshot.as_ref().unwrap().object_digests().len() <= 40);
    assert!(
        cond(&p.gateway_status.conditions, types::ACCEPTED).status,
        "the Gateway itself stays accepted"
    );
}

#[test]
fn backends_must_be_pods_the_service_selects() {
    let mut w = world();
    let k = tcp_only(&mut w, "gw");
    let mut bare = service(NS, "bare", "198.51.100.20", 1883, None);
    bare.selector.clear();
    w.services.insert(NsName::new(NS, "bare"), bare);
    w.refused_backends.insert(
        NsName::new(NS, "echo"),
        "the Service has EndpointSlices that the EndpointSlice controller does not manage".into(),
    );
    for (name, port) in [("bare", 1883), ("echo", 8080), ("broker", 1883)] {
        w.routes.push(route(
            RouteKindIr::Tcp,
            NS,
            name,
            "2026-01-01T00:00:00Z",
            json!({"parentRefs": [{"name": "gw"}], "rules": [{"backendRefs": [{"name": name, "port": port}]}]}),
        ));
    }
    let p = plan_gateway(&w, &k, now());
    let rr = |n: &str| cond(&parents(&p, n)[0].conditions, types::RESOLVED_REFS).clone();
    assert_eq!(rr("bare").reason, reasons::UNSUPPORTED_VALUE);
    assert!(rr("bare").message.contains("no selector"));
    assert_eq!(rr("echo").reason, reasons::UNSUPPORTED_VALUE);
    assert!(rr("echo").message.contains("does not manage"));
    assert!(rr("broker").status);
    let s = p.snapshot.as_ref().unwrap();
    let refused: Vec<EndpointsIr> = s
        .object_digests()
        .iter()
        .filter_map(|d| {
            let (kind, bytes) = s.object(d)?;
            (kind == ObjectKind::GwEndpoints).then(|| serde_json::from_slice(bytes).unwrap())
        })
        .filter(|e: &EndpointsIr| e.service.name != "broker")
        .collect();
    assert!(
        refused.iter().all(|e| e.addresses.is_empty()),
        "{refused:?}"
    );
    w.dataplane.tenancy.allow_unmanaged_endpoints = true;
    let p = plan_gateway(&w, &k, now());
    assert!(cond(&parents(&p, "echo")[0].conditions, types::RESOLVED_REFS).status);
}

#[test]
fn listener_policies_above_the_platform_maxima_are_invalid() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let section = |s: &str| json!([{"group": GATEWAY_GROUP, "kind": "Gateway", "name": "gw", "sectionName": s}]);
    w.listener_policies = vec![
        listener_policy(
            "loud",
            "2026-12-01T00:00:00Z",
            section("udp"),
            Value::Null,
            json!({"replyRatio": 50, "replyAllowanceBytes": 1048576}),
        ),
        listener_policy(
            "quiet",
            "2026-12-01T00:00:00Z",
            section("mqtt"),
            json!({"maxConnections": 200000}),
            Value::Null,
        ),
    ];
    w.dataplane.limit_maxima.max_connections = 50_000;
    let p = plan_gateway(&w, &k, now());
    let c = policy_condition(&w, &[&p], now(), PolicyKind::Listener, "loud");
    assert!(!c.status);
    assert_eq!(c.reason, reasons::INVALID);
    assert!(
        c.message
            .contains("udp.replyRatio 50 is above the platform maximum 3"),
        "{}",
        c.message
    );
    let udp = topo_listener(&p, "udp");
    assert!(udp.limits.udp.as_ref().is_none_or(|u| u.reply_ratio <= 3));
    let q = policy_condition(&w, &[&p], now(), PolicyKind::Listener, "quiet");
    assert!(!q.status);
    assert!(
        q.message
            .contains("maxConnections 200000 is above the platform maximum 50000"),
        "{}",
        q.message
    );
    w.dataplane.limit_maxima.udp_reply_ratio = 100;
    w.dataplane.limit_maxima.udp_reply_allowance_bytes = 1 << 20;
    let p = plan_gateway(&w, &k, now());
    assert!(policy_condition(&w, &[&p], now(), PolicyKind::Listener, "loud").status);
    assert_eq!(
        topo_listener(&p, "udp")
            .limits
            .udp
            .as_ref()
            .unwrap()
            .reply_ratio,
        50
    );
}

#[test]
fn listener_policies_set_socket_buffers_silent_caps_and_unconfirmed_udp_within_the_maxima() {
    let mut w = world();
    let k = tcp_gateway(&mut w);
    let section = |s: &str| json!([{"group": GATEWAY_GROUP, "kind": "Gateway", "name": "gw", "sectionName": s}]);
    w.listener_policies = vec![
        listener_policy(
            "udp",
            "2026-12-01T00:00:00Z",
            section("udp"),
            json!({"socketBufferBytes": 16384}),
            json!({"maxSessions": 1000, "maxUnconfirmedSessions": 50}),
        ),
        listener_policy(
            "mqtt",
            "2026-12-01T00:00:00Z",
            section("mqtt"),
            json!({"maxSilentConnectionsPerSource": 500, "socketBufferBytes": 65536}),
            Value::Null,
        ),
    ];
    let p = plan_gateway(&w, &k, now());
    assert!(policy_condition(&w, &[&p], now(), PolicyKind::Listener, "udp").status);
    let udp = topo_listener(&p, "udp");
    assert_eq!(udp.limits.socket_buffer_bytes, Some(16_384));
    assert_eq!(
        udp.limits.udp.as_ref().unwrap().max_unconfirmed_sessions,
        Some(50)
    );
    let m = policy_condition(&w, &[&p], now(), PolicyKind::Listener, "mqtt");
    assert!(!m.status);
    assert_eq!(m.reason, reasons::INVALID);
    assert!(
        m.message
            .contains("socketBufferBytes 65536 is above the platform maximum 32768"),
        "{}",
        m.message
    );
    let mqtt = topo_listener(&p, "mqtt");
    assert_eq!(mqtt.limits.socket_buffer_bytes, None);
    assert_eq!(mqtt.limits.max_silent_per_source, None);
    w.dataplane.limit_maxima.socket_buffer_bytes = 1 << 20;
    let p = plan_gateway(&w, &k, now());
    assert!(policy_condition(&w, &[&p], now(), PolicyKind::Listener, "mqtt").status);
    let mqtt = topo_listener(&p, "mqtt");
    assert_eq!(mqtt.limits.socket_buffer_bytes, Some(65_536));
    assert_eq!(mqtt.limits.max_silent_per_source, Some(500));
    w.listener_policies[0] = listener_policy(
        "udp",
        "2026-12-01T00:00:00Z",
        section("udp"),
        Value::Null,
        json!({"maxSessions": 10, "maxUnconfirmedSessions": 50}),
    );
    let p = plan_gateway(&w, &k, now());
    let u = policy_condition(&w, &[&p], now(), PolicyKind::Listener, "udp");
    assert!(!u.status);
    assert!(
        u.message
            .contains("udp.maxUnconfirmedSessions must be 1..=maxSessions"),
        "{}",
        u.message
    );
}

#[test]
fn a_name_held_by_another_gateway_is_not_provisioned() {
    let mut w = world();
    let k = tcp_only(&mut w, "gw");
    w.routes.push(route(
        RouteKindIr::Tcp,
        NS,
        "r",
        "2026-01-01T00:00:00Z",
        json!({"parentRefs": [{"name": "gw"}], "rules": [{"backendRefs": [{"name": "broker", "port": 1883}]}]}),
    ));
    let ok = plan_gateway(&w, &k, now());
    applied(&mut w, &k, &ok);
    let owner =
        "the data-plane Deployment fastwaf-system/fwgw-x belongs to Gateway other/b".to_owned();
    w.dataplanes.get_mut(&k).unwrap().name_conflict = Some(owner.clone());
    let p = plan_gateway(&w, &k, now());
    assert!(p.provision.is_none());
    assert!(p.snapshot.is_none());
    let c = cond(&p.gateway_status.conditions, types::PROGRAMMED);
    assert!(!c.status);
    assert_eq!(c.reason, reasons::NAME_IN_USE);
    assert_eq!(c.message, owner);
    assert!(
        p.events
            .iter()
            .any(|e| e.reason == reasons::NAME_IN_USE && e.warning)
    );
    w.dataplanes.get_mut(&k).unwrap().name_conflict = None;
    w.dataplanes.get_mut(&k).unwrap().identity_error =
        Some("the proxies' certificate cannot be issued: no CA".into());
    let p = plan_gateway(&w, &k, now());
    let c = cond(&p.gateway_status.conditions, types::PROGRAMMED);
    assert_eq!(c.reason, reasons::PENDING);
    assert!(c.message.contains("cannot be issued"));
    assert!(
        p.provision.is_some(),
        "the Deployment waits for its certificate Secret"
    );
    let d = &p.provision.as_ref().unwrap().deployment;
    assert_eq!(
        d["metadata"]["annotations"][provision::GATEWAY_UID_ANNOTATION],
        "uid-gw"
    );
}

#[test]
fn broker_policy_identity_maps_to_the_policy_ir() {
    use fastwaf_gw_model::ir::{CertField, IdentityIr};
    let p = mqtt_policy(
        &json!({"identity": {"source": "URI", "bindClientId": true, "deny": ["spiffe://example.com/device/7"]}}),
        false,
    )
    .unwrap();
    assert_eq!(
        p.identity,
        Some(IdentityIr {
            source: CertField::Uri,
            bind_client_id: true,
            bind_username: false,
            allow: Vec::new(),
            deny: vec!["spiffe://example.com/device/7".into()],
        })
    );
    assert_eq!(mqtt_policy(&json!({}), false).unwrap().identity, None);
    assert!(mqtt_policy(&json!({"identity": {"source": "SERIAL"}}), false).is_err());
    let err = mqtt_policy(
        &json!({"identity": {"source": "CN", "deny": ["a*b"]}}),
        false,
    )
    .unwrap_err();
    assert!(err.contains("spec.mqtt/identity/deny/0"), "{err}");
}

fn mixed_listeners(terminate: bool, passthrough: bool) -> Value {
    let mut v = vec![json!({"name": "tcp", "port": 1883, "protocol": "TCP"})];
    if terminate {
        v.push(json!({"name": "tls", "port": 8883, "protocol": "TLS", "hostname": "*.example.com", "tls": {"certificateRefs": [{"name": "cert"}]}}));
    }
    if passthrough {
        v.push(json!({"name": "pass", "port": 9443, "protocol": "TLS", "hostname": "pass.example.com", "tls": {"mode": "Passthrough"}}));
    }
    Value::Array(v)
}

fn route_on<'a>(p: &'a GatewayPlan, listener: &str, route: &str) -> &'a RouteIr {
    let id = topo_listener(p, listener).id;
    p.snapshot
        .as_ref()
        .unwrap()
        .topology
        .routes
        .iter()
        .find(|r| r.name == route && r.listeners.contains(&id))
        .unwrap_or_else(|| panic!("{route} is not on {listener}"))
}

#[test]
fn a_route_on_terminate_and_passthrough_listeners_is_inspected_where_tls_ends() {
    let mut w = world();
    let k = add_gateway(&mut w, gateway("gw", 1, mixed_listeners(true, true)));
    w.routes = vec![route(
        RouteKindIr::Tls,
        NS,
        "mixed",
        "2026-01-01T00:00:00Z",
        json!({
            "parentRefs": [{"name": "gw", "sectionName": "tls"}, {"name": "gw", "sectionName": "pass"}],
            "hostnames": ["pass.example.com", "other.example.com"],
            "rules": backends("broker", 1883)
        }),
    )];
    w.policies = vec![
        BrokerPolicyView::from_value(&json!({
            "metadata": {"namespace": NS, "name": "p", "generation": 2, "creationTimestamp": "2026-01-01T00:00:00Z"},
            "spec": {"targetRefs": [{"kind": "TLSRoute", "name": "mixed"}], "mqtt": {"clients": {"denyIds": ["lost"]}}}
        }))
        .unwrap(),
    ];
    let p = plan_gateway(&w, &k, now());
    sealed_valid(&p);
    let on_tls = route_on(&p, "tls", "mixed");
    let Some(ProtocolIr::Mqtt { policy, .. }) = &on_tls.protocol else {
        panic!("the Terminate listener lost its policy");
    };
    let (_, bytes) = p.snapshot.as_ref().unwrap().object(policy).unwrap();
    let GwPolicyIr::Mqtt(ir) = serde_json::from_slice::<GwPolicyIr>(bytes).unwrap();
    assert_eq!(ir.clients.deny_ids, ["lost"]);
    assert_eq!(on_tls.hostnames, ["other.example.com", "pass.example.com"]);
    let on_pass = route_on(&p, "pass", "mixed");
    assert!(on_pass.protocol.is_none(), "raw where TLS is not ended");
    assert_eq!(on_pass.hostnames, ["pass.example.com"]);
    assert_eq!(on_pass.backends, on_tls.backends);

    let c = policy_condition(&w, &[&p], now(), PolicyKind::Broker, "p");
    assert!(c.status, "{c:?}");
    assert!(
        c.message.contains("inspects TLSRoute app/mixed")
            && c.message.contains("not applied:")
            && c.message.contains("Passthrough"),
        "{}",
        c.message
    );
    let ps = parents(&p, "mixed");
    assert!(cond(&ps[0].conditions, types::POLICY_ATTACHED).status);
    assert!(
        find(&ps[1].conditions, types::POLICY_ATTACHED).is_none(),
        "no inspection through the Passthrough listener's parentRef"
    );
    assert_eq!(listener(&p, "tls").attached_routes, 1);
    assert_eq!(listener(&p, "pass").attached_routes, 1);

    w.policies.clear();
    let p = plan_gateway(&w, &k, now());
    assert!(
        route_on(&p, "tls", "mixed").protocol.is_some(),
        "appProtocol mqtt is parsed on the Terminate listener too"
    );
    assert!(route_on(&p, "pass", "mixed").protocol.is_none());
}

#[test]
fn route_ids_do_not_change_when_a_listener_of_the_other_tls_mode_comes_or_goes() {
    let mut w = world();
    let tls_route = |name: &str, created: &str, host: &str| {
        route(
            RouteKindIr::Tls,
            NS,
            name,
            created,
            json!({"parentRefs": [{"name": "gw"}], "hostnames": [host], "rules": backends("broker", 1883)}),
        )
    };
    w.routes = vec![
        tls_route("first", "2026-01-01T00:00:00Z", "pass.example.com"),
        tls_route("next", "2026-01-01T00:00:01Z", "*.example.com"),
        route(
            RouteKindIr::Tcp,
            NS,
            "tcp",
            "2026-01-01T00:00:02Z",
            json!({"parentRefs": [{"name": "gw", "sectionName": "tcp"}], "rules": backends("echo", 8080)}),
        ),
    ];
    let mut plan = |terminate, passthrough| {
        let k = add_gateway(
            &mut w,
            gateway("gw", 1, mixed_listeners(terminate, passthrough)),
        );
        let p = plan_gateway(&w, &k, now());
        sealed_valid(&p);
        p
    };
    let both = plan(true, true);
    let tls_only = plan(true, false);
    let pass_only = plan(false, true);
    for r in ["first", "next"] {
        assert_eq!(
            route_on(&both, "tls", r).id,
            route_on(&tls_only, "tls", r).id,
            "{r} on tls"
        );
        assert_eq!(
            route_on(&both, "pass", r).id,
            route_on(&pass_only, "pass", r).id,
            "{r} on pass"
        );
        assert_ne!(route_on(&both, "tls", r).id, route_on(&both, "pass", r).id);
    }
    assert!(route_on(&both, "tls", "first").id < route_on(&both, "tls", "next").id);
    assert!(route_on(&both, "pass", "first").id < route_on(&both, "pass", "next").id);
    for p in [&tls_only, &pass_only] {
        assert_eq!(
            route_on(p, "tcp", "tcp").id,
            route_on(&both, "tcp", "tcp").id
        );
    }
}

fn tls_only(cert: &str) -> Value {
    json!([{"name": "tls", "port": 8883, "protocol": "TLS", "hostname": "a.example.com", "tls": {"certificateRefs": [{"name": cert}]}}])
}

#[test]
fn an_accepted_gateway_keeps_its_data_plane_while_no_listener_resolves() {
    let mut w = world();
    with_ca(&mut w, "devices", &test_ca("ca.crt"));
    let mut g = json!({
        "metadata": {"namespace": NS, "name": "gw", "uid": "uid-gw", "generation": 3},
        "spec": {
            "gatewayClassName": "fastwaf",
            "tls": {"frontend": {"default": validation(json!([ca_ref("devices")]))}},
            "listeners": tls_only("cert")
        }
    });
    let k = add_gateway(&mut w, GatewayView::from_value(&g).unwrap());
    let good = plan_gateway(&w, &k, now());
    applied(&mut w, &k, &good);
    let good = plan_gateway(&w, &k, now());
    assert!(cond(&good.gateway_status.conditions, types::PROGRAMMED).status);

    let cert = w.secrets.remove(&NsName::new(NS, "cert")).unwrap();
    let no_cert = plan_gateway(&w, &k, now());
    w.secrets.insert(NsName::new(NS, "cert"), cert);
    w.ca_config_maps.clear();
    let no_ca = plan_gateway(&w, &k, now());
    for (what, p) in [("certificate", &no_cert), ("client CA", &no_ca)] {
        assert_eq!(
            p.provision, good.provision,
            "{what} missing: the Deployment, Service, NetworkPolicy and PDB stay as they are"
        );
        let s = p.snapshot.as_ref().unwrap_or_else(|| {
            panic!("{what} missing: the proxies must be told to unbind the listener")
        });
        assert!(s.topology.listeners.is_empty() && s.topology.routes.is_empty());
        sealed_valid(p);
        let mut w2 = w.clone();
        applied(&mut w2, &k, p);
        w2.secrets.clear();
        let after = plan_gateway(&w2, &k, now());
        for c in [
            cond(&after.gateway_status.conditions, types::PROGRAMMED),
            cond(&listener(&after, "tls").conditions, types::PROGRAMMED),
        ] {
            assert!(!c.status, "{what} missing: {c:?}");
        }
        assert_eq!(
            after.gateway_status.addresses.len(),
            1,
            "the address stays reported"
        );
    }

    g["spec"]["addresses"] = json!([{"value": "203.0.113.9"}]);
    let k = add_gateway(&mut w, GatewayView::from_value(&g).unwrap());
    let refused = plan_gateway(&w, &k, now());
    assert!(refused.provision.is_none() && refused.snapshot.is_none());
}

#[test]
fn references_of_a_refused_gateway_are_not_evaluated() {
    let mut w = world();
    with_ca(&mut w, "devices", &test_ca("ca.crt"));
    let k = frontend_gateway(
        &mut w,
        json!({"default": validation(json!([ca_ref("nope")]))}),
    );
    w.dataplane.tenancy.max_gateways_per_namespace = 1;
    let mut older = gateway("older", 1, tls_only("cert"));
    older.meta.created = at("2020-01-01T00:00:00Z");
    w.gateways.get_mut(&k).unwrap().meta.created = at("2026-01-01T00:00:00Z");
    add_gateway(&mut w, older);
    let p = plan_gateway(&w, &k, now());
    let a = cond(&p.gateway_status.conditions, types::ACCEPTED);
    assert_eq!(
        (a.status, a.reason.as_str()),
        (false, reasons::LIMIT_EXCEEDED)
    );
    assert!(p.events.is_empty(), "{:?}", p.events);
    for l in ["a", "b"] {
        let c = cond(&listener(&p, l).conditions, types::RESOLVED_REFS);
        assert_eq!((c.status, c.reason.as_str()), (false, reasons::PENDING));
        assert!(c.message.contains("not accepted"), "{}", c.message);
    }
    assert!(cond(&listener(&p, "tcp").conditions, types::RESOLVED_REFS).status);
}

#[test]
fn references_of_one_gateway_are_limited() {
    let mut w = world();
    let listeners: Vec<Value> = (0..3)
        .map(|l| {
            let refs: Vec<Value> = (0..if l == 1 { MAX_GATEWAY_REFS } else { 1 })
                .map(|i| json!({"name": if l == 1 { format!("many-{i}") } else { "cert".into() }}))
                .collect();
            json!({"name": format!("l{l}"), "port": 8883 + l, "protocol": "TLS", "tls": {"certificateRefs": refs}})
        })
        .collect();
    let gw = gateway("gw", 1, json!(listeners));
    let refs = gateway_refs(&w, &gw);
    assert_eq!(refs.certificates, [NsName::new(NS, "cert")]);
    assert_eq!(refs.over, BTreeSet::from([1]));
    let k = add_gateway(&mut w, gw);
    let p = plan_gateway(&w, &k, now());
    let c = cond(&listener(&p, "l1").conditions, types::RESOLVED_REFS);
    assert_eq!(
        (c.status, c.reason.as_str()),
        (false, reasons::INVALID_CERTIFICATE_REF)
    );
    assert!(c.message.contains("more than 128"), "{}", c.message);
    for l in ["l0", "l2"] {
        assert!(cond(&listener(&p, l).conditions, types::RESOLVED_REFS).status);
    }
    assert_eq!(p.snapshot.unwrap().topology.listeners.len(), 2);
}

#[test]
fn an_unread_reference_holds_the_whole_gateway() {
    let mut w = world();
    with_ca(&mut w, "devices", &test_ca("ca.crt"));
    let k = frontend_gateway(
        &mut w,
        json!({"default": validation(json!([ca_ref("devices")]))}),
    );
    assert!(plan_gateway(&w, &k, now()).snapshot.is_some());
    let devices = NsName::new(NS, "devices");
    w.ca_config_maps.remove(&devices);
    w.unread_ca_config_maps
        .insert(devices, "cannot be read: refused".into());
    let p = plan_gateway(&w, &k, now());
    assert!(p.snapshot.is_none() && p.provision.is_none());
    assert!(p.hold.as_ref().unwrap().contains("app/devices"));
    assert!(cond(&p.gateway_status.conditions, types::ACCEPTED).status);
    let g = cond(&p.gateway_status.conditions, types::PROGRAMMED);
    assert_eq!((g.status, g.reason.as_str()), (false, reasons::PENDING));
    assert!(
        g.message.contains("cannot be read: refused"),
        "{}",
        g.message
    );
    let l = listener(&p, "a");
    for t in [types::RESOLVED_REFS, types::PROGRAMMED] {
        let c = cond(&l.conditions, t);
        assert_eq!((c.status, c.reason.as_str()), (false, reasons::PENDING));
    }
    assert!(cond(&l.conditions, types::ACCEPTED).status);
}

/// The TLS part of listener `name` in the snapshot, and its conditions.
fn served_tls(p: &GatewayPlan, name: &str) -> Option<ListenerTlsIr> {
    let s = p.snapshot.as_ref().expect("a snapshot");
    let l = s.topology.listeners.iter().find(|l| l.name == name)?;
    l.tls.clone()
}

#[test]
fn a_listener_with_unread_references_uses_the_others_or_is_left_out() {
    let mut w = world();
    let k = NsName::new(NS, "gw");
    let trust = |w: &mut GwWorld, names: &[&str]| {
        let refs: Vec<Value> = names.iter().map(|n| ca_ref(n)).collect();
        frontend_gateway(w, json!({"default": validation(json!(refs))}));
        plan_gateway(w, &k, now())
    };
    with_ca(&mut w, "devices", &test_ca("ca.crt"));
    with_ca(&mut w, "more", &test_ca("ca2.crt"));
    let more = served_tls(&trust(&mut w, &["more"]), "a").unwrap();
    let devices = NsName::new(NS, "devices");
    w.ca_config_maps.remove(&devices);
    w.unread_ca_config_maps
        .insert(devices, "cannot be read: refused".into());
    assert!(trust(&mut w, &["devices", "more"]).hold.is_some());

    w.published.insert(k.clone());
    let p = trust(&mut w, &["more", "devices"]);
    assert!(p.hold.is_none() && p.provision.is_some());
    let after = served_tls(&p, "a").unwrap();
    assert_eq!(after.client_auth, ClientAuth::Required);
    assert_eq!(after.client_ca, more.client_ca, "only what was read");
    sealed_valid(&p);
    let l = listener(&p, "a");
    for t in [types::RESOLVED_REFS, types::PROGRAMMED] {
        let c = cond(&l.conditions, t);
        assert_eq!((c.status, c.reason.as_str()), (false, reasons::PENDING));
        assert!(c.message.contains("other references"), "{}", c.message);
    }

    let p = trust(&mut w, &["devices"]);
    assert!(
        served_tls(&p, "a").is_none(),
        "never served without the check the Gateway asks for"
    );
    let served = |p: &GatewayPlan, name: &str| {
        let t = &p.snapshot.as_ref().unwrap().topology;
        t.listeners.iter().any(|l| l.name == name)
    };
    assert!(served(&p, "tcp"), "the other listeners are served");

    let cert = NsName::new(NS, "cert");
    w.secrets.remove(&cert);
    w.unread_secrets
        .insert(cert, "cannot be read: refused".into());
    let p = trust(&mut w, &["more"]);
    assert!(!served(&p, "a") && served(&p, "tcp"));
}

#[test]
fn the_names_of_an_unserved_listener_do_not_go_to_a_wider_one() {
    let mut w = world();
    with_ca(&mut w, "devices", &test_ca("ca.crt"));
    let tls = |name: &str, host: Option<&str>, secret: Option<&str>| {
        let mut l =
            json!({"name": name, "port": 8883, "protocol": "TLS", "tls": {"mode": "Passthrough"}});
        if let Some(h) = host {
            l["hostname"] = json!(h);
        }
        if let Some(s) = secret {
            l["tls"] = json!({"certificateRefs": [{"name": s}]});
        }
        l
    };
    let gw = |w: &mut GwWorld, listeners: Value, ca: &str| {
        let mut v = json!({
            "metadata": {"namespace": NS, "name": "gw", "uid": "uid-gw", "generation": 3},
            "spec": {"gatewayClassName": "fastwaf", "listeners": listeners}
        });
        v["spec"]["tls"] = json!({"frontend": {"default": validation(json!([ca_ref(ca)]))}});
        add_gateway(w, GatewayView::from_value(&v).unwrap())
    };
    w.routes = vec![route(
        RouteKindIr::Tls,
        NS,
        "r",
        "2026-01-01T00:00:00Z",
        json!({"parentRefs": [{"name": "gw"}], "hostnames": ["admin.example.com"], "rules": backends("echo", 8080)}),
    )];
    let refuses = |p: &GatewayPlan, name: &str| {
        let t = &p.snapshot.as_ref().unwrap().topology;
        let Some(l) = t.listeners.iter().find(|l| l.name == name) else {
            return false;
        };
        let tls = l.tls.as_ref().unwrap();
        assert_eq!(tls.mode, TlsMode::Passthrough);
        assert!(t.routes.iter().all(|r| !r.listeners.contains(&l.id)));
        true
    };
    let host = Some("Admin.example.com.");
    let k = gw(
        &mut w,
        json!([
            tls("admin", host, Some("cert")),
            tls("wide", Some("*.example.com"), Some("cert"))
        ]),
        "devices",
    );
    let served = plan_gateway(&w, &k, now());
    let id = |p: &GatewayPlan| {
        let t = &p.snapshot.as_ref().unwrap().topology;
        t.listeners.iter().find(|l| l.name == "admin").unwrap().id
    };
    let before = id(&served);

    for wide in [Some("*.example.com"), None] {
        let all = json!([
            tls("admin", host, Some("gone")),
            tls("wide", wide, Some("cert")),
            tls("other", Some("x.example.net"), Some("gone"))
        ]);
        let k = gw(&mut w, all, "devices");
        let p = plan_gateway(&w, &k, now());
        sealed_valid(&p);
        assert!(refuses(&p, "admin"), "{wide:?}");
        assert_eq!(id(&p), before);
        assert_eq!(refuses(&p, "other"), wide.is_none());
        let c = listener(&p, "admin");
        assert!(!cond(&c.conditions, types::PROGRAMMED).status);
    }

    let all = json!([
        tls("admin", host, Some("cert")),
        tls("second", Some("b.example.com"), Some("cert")),
        tls("wide", None, None)
    ]);
    let k = gw(&mut w, all, "gone");
    let p = plan_gateway(&w, &k, now());
    sealed_valid(&p);
    assert!(
        refuses(&p, "admin") && refuses(&p, "second"),
        "also when the listener is not accepted for its client CA"
    );
    assert_eq!(id(&p), before);

    let alone = json!([
        tls("admin", host, Some("gone")),
        tls("narrow", Some("x.example.com"), Some("cert"))
    ]);
    let k = gw(&mut w, alone, "devices");
    let p = plan_gateway(&w, &k, now());
    assert!(!refuses(&p, "admin"), "no other listener has its name");
}

#[test]
fn a_listener_that_is_not_served_keeps_the_limits_of_its_policies() {
    let mut w = world();
    let gw = |w: &mut GwWorld, secret: &str| {
        let tls = |name: &str, host: &str, secret: &str| json!({"name": name, "port": 8883, "protocol": "TLS", "hostname": host, "tls": {"certificateRefs": [{"name": secret}]}});
        let all = json!([
            tls("admin", "admin.example.com", secret),
            tls("wide", "*.example.com", "cert")
        ]);
        add_gateway(w, gateway("gw", 1, all))
    };
    let target = |section: Option<&str>| {
        let mut t = json!({"group": GATEWAY_GROUP, "kind": "Gateway", "name": "gw"});
        if let Some(s) = section {
            t["sectionName"] = json!(s);
        }
        json!([t])
    };
    let t0 = "2026-12-01T00:00:00Z";
    let all = listener_policy(
        "all",
        t0,
        target(None),
        json!({"maxConnections": 700, "allowCIDRs": ["198.51.100.0/24"], "connectionRatePerSource": {"requests": 10, "period": "1s"}}),
        Value::Null,
    );
    let admin = |name: &str, created: &str, limits: Value| {
        listener_policy(name, created, target(Some("admin")), limits, Value::Null)
    };
    let own = admin(
        "own",
        t0,
        json!({"maxConnections": 50, "maxConnectionsPerSource": 20, "allowCIDRs": ["203.0.113.0/28"]}),
    );
    let later = admin(
        "later",
        "2026-12-02T00:00:00Z",
        json!({"maxConnections": 9}),
    );
    let wide = listener_policy(
        "wide",
        t0,
        target(Some("wide")),
        json!({"allowCIDRs": ["198.51.100.0/28"]}),
        Value::Null,
    );
    let limits = |p: &GatewayPlan| -> BTreeMap<String, ListenerLimitsIr> {
        let t = &p.snapshot.as_ref().unwrap().topology;
        let of = |l: &ListenerIr| (l.name.clone(), l.limits.clone());
        t.listeners.iter().map(of).collect()
    };
    for (policies, caps) in [
        (vec![all.clone()], 700),
        (vec![own.clone(), later.clone()], 50),
        (vec![all, own, later, wide], 50),
    ] {
        w.listener_policies = policies;
        let k = gw(&mut w, "cert");
        let served = plan_gateway(&w, &k, now());
        gw(&mut w, "gone");
        let p = plan_gateway(&w, &k, now());
        sealed_valid(&p);
        let first = &p.snapshot.as_ref().unwrap().topology.listeners[0];
        assert_eq!(first.name, "admin", "its caps count for the port");
        assert_eq!(first.tls.as_ref().unwrap().mode, TlsMode::Passthrough);
        assert_eq!(first.limits.max_connections, caps);
        assert!(!first.limits.allow_cidrs.is_empty());
        assert_eq!(limits(&p), limits(&served));
        if w.listener_policies.len() == 4 {
            let status =
                |p: &GatewayPlan| policy_condition(&w, &[p], now(), PolicyKind::Listener, "wide");
            assert!(status(&p).message.contains("listener admin"));
            assert_eq!(status(&p), status(&served));
        }
        for name in ["own", "later"] {
            if w.listener_policies.iter().any(|q| q.meta.key.name == name) {
                let c = policy_condition(&w, &[&p], now(), PolicyKind::Listener, name);
                assert_eq!(
                    (c.status, c.reason.as_str()),
                    (false, reasons::TARGET_NOT_FOUND)
                );
            }
        }
    }
}
