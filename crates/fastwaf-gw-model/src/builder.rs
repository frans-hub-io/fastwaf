//! [`SnapshotBuilder`]: gateway objects in, a sealed format-2 manifest and its objects out.
//!
//! The controller publishes what [`SnapshotBuilder::seal`] returns through its own
//! `SnapshotPusher`; the proxy's tests build snapshots with it in process. Objects are stored
//! as canonical JSON (`fastwaf_ir::to_canonical_vec`) and keyed by the sha256 of those bytes.
//! The objects of the WAF part come ready from the WAF compiler ([`SnapshotBuilder::add_waf`]).

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use chrono::{DateTime, Utc};
use fastwaf_core::{Digest, SnapshotError};
use fastwaf_snapshot::{
    GATEWAY_MANIFEST_FORMAT, MAX_OBJECT_BYTES, MAX_OBJECTS, Manifest, ObjectKind, ObjectRef,
};

/// What [`SnapshotBuilder::seal`] returns: the manifest and the canonical bytes of every
/// object it lists, by digest (what `SnapshotPusher::publish` takes).
pub type SealedSnapshot = (Manifest, HashMap<Digest, Arc<[u8]>>);

/// Object format of every gateway object.
pub const GATEWAY_OBJECT_FORMAT: u32 = 1;

/// Collects gateway objects by digest and seals them into a gateway manifest.
#[derive(Clone, Debug, Default)]
pub struct SnapshotBuilder {
    objects: BTreeMap<Digest, (ObjectKind, Arc<[u8]>)>,
    plugins: BTreeMap<Digest, String>,
}

fn format_error(message: String) -> SnapshotError {
    SnapshotError::Format { message }
}

impl SnapshotBuilder {
    /// An empty builder.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `value` as an object of `kind` and returns its digest. Adding the same value twice
    /// is a no-op. Only gateway kinds are accepted ([`SnapshotBuilder::add_waf`] takes the
    /// others); the same bytes under two kinds, or an
    /// object above `MAX_OBJECT_BYTES`, is an error.
    pub fn add<T: serde::Serialize>(
        &mut self,
        kind: ObjectKind,
        value: &T,
    ) -> Result<Digest, SnapshotError> {
        if !kind.is_gateway() {
            return Err(format_error(format!(
                "{kind:?} is not a gateway object kind"
            )));
        }
        let bytes = fastwaf_ir::to_canonical_vec(value).map_err(|e| SnapshotError::Decode {
            object: format!("{kind:?}"),
            message: e.to_string(),
        })?;
        if bytes.len() as u64 > MAX_OBJECT_BYTES {
            return Err(SnapshotError::Budget {
                message: format!("{kind:?} object is {} bytes", bytes.len()),
            });
        }
        self.insert(kind, bytes.into())
    }

    /// Adds the canonical bytes of a WAF object (not a gateway kind); `plugin` is set exactly
    /// on an `EXTENSION`. The digest is computed here, so the caller can compare it with the
    /// one its objects refer to.
    pub fn add_waf(
        &mut self,
        kind: ObjectKind,
        bytes: Arc<[u8]>,
        plugin: Option<&str>,
    ) -> Result<Digest, SnapshotError> {
        if kind.is_gateway() {
            return Err(format_error(format!("{kind:?} is not a WAF object kind")));
        }
        if (kind == ObjectKind::Extension) != plugin.is_some() {
            return Err(format_error(format!("{kind:?} object plugin field")));
        }
        if bytes.len() as u64 > MAX_OBJECT_BYTES {
            return Err(SnapshotError::Budget {
                message: format!("{kind:?} object is {} bytes", bytes.len()),
            });
        }
        let digest = self.insert(kind, bytes)?;
        if let Some(plugin) = plugin {
            self.plugins.insert(digest, plugin.to_owned());
        }
        Ok(digest)
    }

    fn insert(&mut self, kind: ObjectKind, bytes: Arc<[u8]>) -> Result<Digest, SnapshotError> {
        let digest = Digest::sha256(&bytes);
        match self.objects.get(&digest) {
            Some((existing, _)) if *existing != kind => Err(format_error(format!(
                "object {digest} added as {existing:?} and as {kind:?}"
            ))),
            Some(_) => Ok(digest),
            None => {
                self.objects.insert(digest, (kind, bytes));
                Ok(digest)
            }
        }
    }

    /// Objects added so far.
    pub fn len(&self) -> usize {
        self.objects.len()
    }

    /// True when nothing was added.
    pub fn is_empty(&self) -> bool {
        self.objects.is_empty()
    }

    /// The kind and canonical bytes of an added object.
    pub fn get(&self, digest: &Digest) -> Option<(ObjectKind, &Arc<[u8]>)> {
        self.objects.get(digest).map(|(k, b)| (*k, b))
    }

    /// Overwrites with zeros the canonical bytes of every secret object (`GW_TLS_CERT`,
    /// `GW_OIDC_CREDENTIALS`) that this builder holds alone; bytes shared with a clone or a sealed snapshot are left to the
    /// last holder. The builder keeps the objects, so call this only when it is about to be
    /// dropped.
    pub fn zero_secrets(&mut self) {
        for (kind, bytes) in self.objects.values_mut() {
            if kind.is_secret()
                && let Some(b) = Arc::get_mut(bytes)
            {
                b.fill(0);
                std::hint::black_box(&*b);
            }
        }
    }

    /// Seals a format-2 manifest created now. `settings` must be a `GW_SETTINGS` object and
    /// `topology` a `GW_TOPOLOGY` object of this builder. The manifest passes
    /// `Manifest::verify_gateway`; the object contents are not checked here (see
    /// [`crate::ir::validate`]), so tests can build snapshots the data plane must refuse.
    pub fn seal(
        self,
        settings: Digest,
        topology: Digest,
        epoch: u64,
        sequence: u64,
        controller: &str,
    ) -> Result<SealedSnapshot, SnapshotError> {
        let now = DateTime::<Utc>::from(std::time::SystemTime::now());
        self.seal_at(settings, topology, epoch, sequence, controller, now)
    }

    /// [`SnapshotBuilder::seal`] with a fixed creation time, for reproducible manifests.
    pub fn seal_at(
        self,
        settings: Digest,
        topology: Digest,
        epoch: u64,
        sequence: u64,
        controller: &str,
        created_at: DateTime<Utc>,
    ) -> Result<SealedSnapshot, SnapshotError> {
        if self.objects.len() > MAX_OBJECTS {
            return Err(SnapshotError::Budget {
                message: format!("{} objects, limit {MAX_OBJECTS}", self.objects.len()),
            });
        }
        let refs: Vec<ObjectRef> = self
            .objects
            .iter()
            .map(|(digest, (kind, bytes))| ObjectRef {
                digest: *digest,
                kind: *kind,
                format: GATEWAY_OBJECT_FORMAT,
                size: bytes.len() as u64,
                plugin: self.plugins.get(digest).cloned(),
            })
            .collect();
        let manifest = Manifest {
            format: GATEWAY_MANIFEST_FORMAT,
            epoch,
            sequence,
            created_at,
            controller: controller.to_owned(),
            settings,
            bindings: topology,
            objects: refs,
            digest: Digest::from_bytes([0; 32]),
        }
        .seal()
        .map_err(|e| SnapshotError::Decode {
            object: "manifest".into(),
            message: e.to_string(),
        })?;
        manifest.verify_gateway()?;
        let objects = self
            .objects
            .into_iter()
            .map(|(digest, (_, bytes))| (digest, bytes))
            .collect();
        Ok((manifest, objects))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ids::{ListenerId, RouteId};
    use crate::ir::*;

    fn settings() -> GwSettingsIr {
        GwSettingsIr::new(GatewayRefIr {
            namespace: "iot".into(),
            name: "edge".into(),
            uid: "00000000-0000-0000-0000-000000000001".into(),
            generation: 3,
        })
    }

    fn mqtt_policy() -> GwPolicyIr {
        GwPolicyIr::Mqtt(MqttPolicyIr {
            default: PolicyAction::Deny,
            clients: ClientRulesIr::default(),
            rules: vec![TopicRuleIr {
                name: "own".into(),
                action: PolicyAction::Allow,
                operations: vec![TopicOperation::Publish, TopicOperation::Subscribe],
                topics: vec!["devices/%c/#".into()],
                clients: None,
            }],
            max_qos: 1,
            allow_retain: false,
            rate_limits: vec![MqttRateLimitIr {
                name: "per-client".into(),
                key: MqttRateKey::ClientId,
                requests: 10,
                period_ms: 1000,
                burst: 20,
            }],
            audit: AuditIr::default(),
            identity: None,
        })
    }

    struct Built {
        manifest: Manifest,
        objects: HashMap<Digest, Arc<[u8]>>,
        settings: GwSettingsIr,
        topology: GwTopologyIr,
    }

    fn build(mutate: impl FnOnce(&mut GwTopologyIr, &mut Digests)) -> Built {
        let mut b = SnapshotBuilder::new();
        let s = settings();
        let settings_d = b.add(ObjectKind::GwSettings, &s).unwrap();
        let endpoints = b
            .add(
                ObjectKind::GwEndpoints,
                &EndpointsIr {
                    service: NsNameIr {
                        namespace: "iot".into(),
                        name: "mosquitto".into(),
                    },
                    port: 1883,
                    addresses: vec!["198.51.100.10:1883".parse().unwrap()],
                },
            )
            .unwrap();
        let policy = b.add(ObjectKind::GwPolicy, &mqtt_policy()).unwrap();
        let cert = b
            .add(
                ObjectKind::GwTlsCert,
                &TlsCertIr {
                    salt: "0123456789abcdef0123456789abcdef".into(),
                    source: NsNameIr {
                        namespace: "iot".into(),
                        name: "mqtt-tls".into(),
                    },
                    chain_pem: "chain".into(),
                    key_pem: "key".into(),
                    dns_names: vec!["mqtt.example.com".into()],
                    not_after: 1_900_000_000,
                },
            )
            .unwrap();
        let ca = b
            .add(
                ObjectKind::GwClientCa,
                &ClientCaIr {
                    source: NsNameIr {
                        namespace: "iot".into(),
                        name: "devices-ca".into(),
                    },
                    bundle_pem: "ca".into(),
                },
            )
            .unwrap();
        let mut d = Digests {
            endpoints,
            policy,
            cert,
            ca,
        };
        let mut topology = GwTopologyIr {
            listeners: vec![
                ListenerIr {
                    id: ListenerId(1),
                    name: "mqtt".into(),
                    port: 1883,
                    protocol: L4Protocol::Tcp,
                    hostname: None,
                    tls: None,
                    mode: ListenerMode::Enforce,
                    override_until: None,
                    limits: ListenerLimitsIr::default(),
                    http: None,
                },
                ListenerIr {
                    id: ListenerId(2),
                    name: "mqtts".into(),
                    port: 8883,
                    protocol: L4Protocol::Tls,
                    hostname: Some("mqtt.example.com".into()),
                    tls: Some(ListenerTlsIr {
                        mode: TlsMode::Terminate,
                        certificates: vec![d.cert],
                        client_ca: Some(d.ca),
                        client_sans: vec![],
                        client_auth: ClientAuth::Optional,
                    }),
                    mode: ListenerMode::Enforce,
                    override_until: None,
                    limits: ListenerLimitsIr::default(),
                    http: None,
                },
                ListenerIr {
                    id: ListenerId(3),
                    name: "coap".into(),
                    port: 5683,
                    protocol: L4Protocol::Udp,
                    hostname: None,
                    tls: None,
                    mode: ListenerMode::Enforce,
                    override_until: None,
                    limits: ListenerLimitsIr::default(),
                    http: None,
                },
            ],
            http_routes: vec![],
            routes: vec![
                RouteIr {
                    id: RouteId(1),
                    kind: RouteKindIr::Tcp,
                    namespace: "iot".into(),
                    name: "mqtt".into(),
                    listeners: vec![ListenerId(1)],
                    hostnames: vec![],
                    backends: vec![BackendIr {
                        endpoints: d.endpoints,
                        weight: 1,
                        tls: None,
                    }],
                    protocol: Some(ProtocolIr::Mqtt {
                        policy: d.policy,
                        limits: MqttLimitsIr::default(),
                    }),
                },
                RouteIr {
                    id: RouteId(2),
                    kind: RouteKindIr::Tls,
                    namespace: "iot".into(),
                    name: "mqtts".into(),
                    listeners: vec![ListenerId(2)],
                    hostnames: vec!["mqtt.example.com".into()],
                    backends: vec![BackendIr {
                        endpoints: d.endpoints,
                        weight: 1,
                        tls: None,
                    }],
                    protocol: Some(ProtocolIr::Mqtt {
                        policy: d.policy,
                        limits: MqttLimitsIr::default(),
                    }),
                },
                RouteIr {
                    id: RouteId(3),
                    kind: RouteKindIr::Udp,
                    namespace: "iot".into(),
                    name: "coap".into(),
                    listeners: vec![ListenerId(3)],
                    hostnames: vec![],
                    backends: vec![BackendIr {
                        endpoints: d.endpoints,
                        weight: 1,
                        tls: None,
                    }],
                    protocol: None,
                },
            ],
        };
        mutate(&mut topology, &mut d);
        let topology_d = b.add(ObjectKind::GwTopology, &topology).unwrap();
        let created = "2026-12-19T10:00:00Z".parse().unwrap();
        let (manifest, objects) = b
            .seal_at(settings_d, topology_d, 4, 17, "0.1.4", created)
            .unwrap();
        Built {
            manifest,
            objects,
            settings: s,
            topology,
        }
    }

    struct Digests {
        endpoints: Digest,
        policy: Digest,
        cert: Digest,
        ca: Digest,
    }

    fn problems(b: &Built) -> Vec<String> {
        match validate(&b.manifest, &b.settings, &b.topology) {
            Ok(()) => vec![],
            Err(SnapshotError::Compile { diagnostics, .. }) => {
                diagnostics.into_iter().map(|d| d.message).collect()
            }
            Err(e) => panic!("unexpected {e}"),
        }
    }

    #[test]
    fn seals_a_verifiable_gateway_manifest() {
        let b = build(|_, _| {});
        let m = &b.manifest;
        assert_eq!(m.format, GATEWAY_MANIFEST_FORMAT);
        assert_eq!(m.position(), (4, 17));
        m.verify_gateway().unwrap();
        assert!(m.verify().is_err());
        assert_eq!(m.objects.len(), 6);
        assert_eq!(b.objects.len(), 6);
        let mut sorted = m.objects.clone();
        sorted.sort_by_key(|o| o.digest);
        assert_eq!(sorted, m.objects);
        for o in &m.objects {
            let bytes = &b.objects[&o.digest];
            assert_eq!(Digest::sha256(bytes), o.digest);
            assert_eq!(bytes.len() as u64, o.size);
            assert_eq!(o.format, 1);
            assert!(o.plugin.is_none());
        }
        assert_eq!(m.objects.iter().filter(|o| o.kind.is_secret()).count(), 1);
        let topology: GwTopologyIr = serde_json::from_slice(&b.objects[&m.bindings]).unwrap();
        assert_eq!(topology, b.topology);
        let settings: GwSettingsIr = serde_json::from_slice(&b.objects[&m.settings]).unwrap();
        assert_eq!(settings, b.settings);
        let bytes = m.to_canonical_bytes().unwrap();
        assert_eq!(&Manifest::from_gateway_bytes(&bytes).unwrap(), m);
        assert!(Manifest::from_bytes(&bytes).is_err());
        assert_eq!(problems(&b), Vec::<String>::new());
    }

    #[test]
    fn secret_objects_held_alone_are_zeroed() {
        let mut b = SnapshotBuilder::new();
        let cert = TlsCertIr {
            salt: "0".repeat(32),
            source: NsNameIr {
                namespace: "iot".into(),
                name: "c".into(),
            },
            chain_pem: "chain".into(),
            key_pem: "key material".into(),
            dns_names: vec![],
            not_after: 0,
        };
        let secret = b.add(ObjectKind::GwTlsCert, &cert).unwrap();
        let plain = b.add(ObjectKind::GwSettings, &settings()).unwrap();
        let shared = b.clone();
        b.zero_secrets();
        assert!(
            b.get(&secret).unwrap().1.iter().any(|x| *x != 0),
            "bytes shared with a clone are left to the last holder"
        );
        drop(shared);
        b.zero_secrets();
        assert!(b.get(&secret).unwrap().1.iter().all(|x| *x == 0));
        assert!(b.get(&plain).unwrap().1.iter().any(|x| *x != 0));
    }

    #[test]
    fn same_input_same_digests() {
        let a = build(|_, _| {});
        let b = build(|_, _| {});
        assert_eq!(a.manifest, b.manifest);
        let text = String::from_utf8(b.objects[&b.manifest.bindings].to_vec()).unwrap();
        assert!(text.contains(r#""protocol":"TCP""#), "{text}");
        assert!(text.contains(r#""protocol":"mqtt""#), "{text}");
        assert!(text.contains(r#""overrideUntil":null"#), "{text}");
    }

    #[test]
    fn add_rejects_waf_kinds_and_kind_clashes() {
        let mut b = SnapshotBuilder::new();
        assert!(matches!(
            b.add(ObjectKind::Policy, &settings()),
            Err(SnapshotError::Format { .. })
        ));
        let d = b.add(ObjectKind::GwSettings, &settings()).unwrap();
        assert_eq!(b.add(ObjectKind::GwSettings, &settings()).unwrap(), d);
        assert_eq!(b.len(), 1);
        assert!(matches!(
            b.add(ObjectKind::GwTopology, &settings()),
            Err(SnapshotError::Format { .. })
        ));
        assert_eq!(b.get(&d).unwrap().0, ObjectKind::GwSettings);
    }

    #[test]
    fn seal_checks_settings_and_topology_kinds() {
        let mut b = SnapshotBuilder::new();
        let s = b.add(ObjectKind::GwSettings, &settings()).unwrap();
        let t = b
            .add(ObjectKind::GwTopology, &GwTopologyIr::default())
            .unwrap();
        assert!(b.clone().seal(t, s, 1, 1, "x").is_err());
        assert!(
            b.clone()
                .seal(s, Digest::sha256(b"none"), 1, 1, "x")
                .is_err()
        );
        let (m, _) = b.seal(s, t, 1, 1, "x").unwrap();
        m.verify_gateway().unwrap();
    }

    #[test]
    fn validate_reports_every_broken_rule() {
        let b = build(|t, d| {
            t.listeners[1].port = 1883;
            t.listeners[2].mode = ListenerMode::Observe;
            t.routes[0].backends[0].endpoints = d.policy;
            t.routes[1].listeners.push(ListenerId(9));
            t.routes[2].protocol = Some(ProtocolIr::Mqtt {
                policy: d.policy,
                limits: MqttLimitsIr::default(),
            });
        });
        let p = problems(&b);
        let expect = [
            "tcp port 1883 used twice",
            "mode Observe without overrideUntil",
            "is GwPolicy, expected GwEndpoints",
            "listener 9 not found",
            "protocol on a UDP route",
        ];
        for e in expect {
            assert!(p.iter().any(|m| m.contains(e)), "missing {e:?} in {p:?}");
        }
        assert_eq!(p.len(), expect.len(), "{p:?}");
    }

    #[test]
    fn validate_tls_and_attachment_rules() {
        let b = build(|t, d| {
            let tls = t.listeners[1].tls.as_mut().unwrap();
            tls.mode = TlsMode::Passthrough;
            tls.certificates.clear();
            tls.client_ca = None;
            tls.client_auth = ClientAuth::None;
            t.listeners[0].tls = Some(ListenerTlsIr {
                mode: TlsMode::Terminate,
                certificates: vec![d.ca],
                client_ca: None,
                client_sans: vec![],
                client_auth: ClientAuth::None,
            });
            t.routes.push(RouteIr {
                id: RouteId(4),
                kind: RouteKindIr::Tcp,
                namespace: "iot".into(),
                name: "second".into(),
                listeners: vec![ListenerId(1)],
                hostnames: vec!["a.example.com".into()],
                backends: vec![],
                protocol: None,
            });
            t.routes[2].listeners = vec![ListenerId(1)];
        });
        let p = problems(&b);
        let expect = [
            "tls on a Tcp listener",
            "protocol inspection on passthrough listener 2",
            "Udp route on Tcp listener 1",
            "listener 1 already carries route 1",
            "hostnames on a Tcp route",
        ];
        for e in expect {
            assert!(p.iter().any(|m| m.contains(e)), "missing {e:?} in {p:?}");
        }
    }

    #[test]
    fn tls_listeners_share_a_port_only_with_distinct_hostnames() {
        let passthrough = |id: u32, host: Option<&str>| ListenerIr {
            id: ListenerId(id),
            name: format!("tls-{id}"),
            port: 8883,
            protocol: L4Protocol::Tls,
            hostname: host.map(str::to_owned),
            tls: Some(ListenerTlsIr {
                mode: TlsMode::Passthrough,
                certificates: vec![],
                client_ca: None,
                client_sans: vec![],
                client_auth: ClientAuth::None,
            }),
            mode: ListenerMode::Enforce,
            override_until: None,
            limits: ListenerLimitsIr::default(),
            http: None,
        };
        let ok = build(|t, _| {
            t.listeners.push(passthrough(4, Some("other.example.com")));
            t.listeners.push(passthrough(5, Some("*.example.com")));
            t.listeners.push(passthrough(6, None));
        });
        assert_eq!(problems(&ok), Vec::<String>::new());
        let bad = build(|t, _| {
            t.listeners.push(passthrough(4, Some("MQTT.example.com.")));
            t.listeners.push(passthrough(5, None));
            t.listeners.push(passthrough(6, None));
        });
        let p = problems(&bad);
        for e in [
            "listener 4 (tls-4): hostname mqtt.example.com used twice on tcp port 8883",
            "listener 6 (tls-6): hostname (none) used twice on tcp port 8883",
        ] {
            assert!(p.iter().any(|m| m.contains(e)), "missing {e:?} in {p:?}");
        }
        assert_eq!(p.len(), 2, "{p:?}");
        let tcp = build(|t, _| t.listeners[0].port = 8883);
        assert_eq!(
            problems(&tcp),
            vec!["listener 2 (mqtts): tcp port 8883 used twice".to_owned()],
            "a TCP listener owns its port"
        );
    }

    #[test]
    fn validate_settings_and_sorting() {
        let mut b = build(|t, _| {
            t.routes.swap(0, 1);
            t.listeners[0].limits.max_connections_per_source = 20_000;
        });
        b.settings.udp.max_datagram = 70_000;
        b.settings.drain.window_ms = 0;
        b.settings.budget.conn_reserve_bytes = 4096;
        let p = problems(&b);
        for e in [
            "route 1 (iot/mqtt): ids not unique or not sorted",
            "maxConnectionsPerSource must be 1..=maxConnections",
            "udp.maxDatagram must be 1..=65507",
            "drain.windowMs is 0",
            "budget.connReserveBytes below 8192",
        ] {
            assert!(p.iter().any(|m| m.contains(e)), "missing {e:?} in {p:?}");
        }
    }
}
