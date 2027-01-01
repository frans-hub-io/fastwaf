//! A gateway with HTTP listeners, routes to backends and the WAF part of its snapshot.
#![allow(dead_code)]

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;

use fastwaf_core::{Digest, RouteKind};
use fastwaf_gw_model::http::*;
use fastwaf_gw_model::ir::*;
use fastwaf_gw_model::{ListenerId, RouteId};
use fastwaf_ir::{
    BindingTableIr, ExtensionIr, ExtensionRef, PolicyIr, ResponseIr, RouteBindingIr, SettingsIr,
    TestModeIr, UnmappedAction, UnmappedBindingIr, to_canonical_vec,
};
use fastwaf_snapshot::{Manifest, ObjectKind};

use crate::common::World;

pub struct Site {
    pub world: World,
    /// The policy names a rule set that is not in the snapshot.
    pub broken: bool,
    pub bound: Vec<&'static str>,
    pub extensions: Vec<ExtensionIr>,
    pub response: Option<ResponseIr>,
    pub streamed_requests: bool,
    pub long_budget: bool,
}

impl Site {
    pub fn new() -> Self {
        Site {
            world: World::new(),
            broken: false,
            bound: Vec::new(),
            extensions: Vec::new(),
            response: None,
            streamed_requests: false,
            long_budget: false,
        }
    }

    pub fn http_listener(&mut self, id: u32, port: u16, protocol: L4Protocol, host: Option<&str>) {
        let l = self.world.listener(id, &format!("l{id}"), port, protocol);
        l.hostname = host.map(str::to_owned);
        l.http = Some(HttpListenerIr::default());
    }

    /// A route `name` for every path on `listener`, with a policy.
    pub fn route(
        &mut self,
        id: u32,
        name: &'static str,
        listener: u32,
        host: &str,
        to: SocketAddr,
    ) {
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
    pub fn features(&mut self, id: u32) -> &mut RuleFeaturesIr {
        let route = self
            .world
            .http_routes
            .iter_mut()
            .find(|r| r.id == RouteId(id));
        route.unwrap().rules[0].features.get_or_insert_default()
    }

    /// Adds the WAF part: the base rules for every route in `bound`, nothing for others.
    pub fn policies(&mut self) {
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
        policy.response.clone_from(&self.response);
        if self.streamed_requests {
            policy.body.mode = fastwaf_ir::BodyMode::Streamed;
        }
        if self.response.is_some() || self.streamed_requests || self.long_budget {
            // The tests are not built with optimization and the machine can be busy.
            policy.timeouts.request_cpu_budget_ms = 20_000;
            policy.timeouts.message_timeout_ms = 5_000;
        }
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

    pub fn seal(&mut self) -> (Manifest, HashMap<Digest, Arc<[u8]>>) {
        let without_waf = self.world.builder.clone();
        self.policies();
        let sealed = self.world.seal();
        self.world.builder = without_waf;
        sealed
    }

    pub async fn apply(&mut self, proxy: &fastwaf_gw_proxy::Proxy) {
        let (manifest, objects) = self.seal();
        assert!(proxy.apply(&manifest, &objects).await.unwrap().is_empty());
    }
}
