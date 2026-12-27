use std::collections::{BTreeMap, BTreeSet};

use fastwaf_core::diag::codes;
use fastwaf_core::{Digest, PolicyKey};
use proptest::prelude::*;

use super::*;

fn digest_of(s: &str) -> Digest {
    Digest::sha256(s.as_bytes())
}

fn sample_policy() -> PolicyIr {
    let mut p = PolicyIr::with_defaults(digest_of("crs"));
    p.origins.push(PolicyOrigin {
        key: PolicyKey::new("shop", "orders-api"),
        uid: "3f9a".into(),
        generation: 4,
        level: Level::Route,
    });
    p.static_rules.push(StaticRuleIr {
        name: "block-scanner-range".into(),
        action: StaticAction::Deny,
        comment: "abusive range".into(),
        tags: Vec::new(),
        r#match: StaticMatchIr {
            source_cidrs: vec!["203.0.113.0/24".parse().unwrap()],
            methods: vec!["GET".into()],
            paths: vec![PathMatchIr {
                r#type: PathMatchType::Exact,
                value: "/healthz".into(),
            }],
            headers: vec![],
        },
    });
    p.signatures.families = BTreeMap::from([(Family::Php, false), (Family::Java, false)]);
    p.signatures.disabled_rules = BTreeSet::from(["920350".to_owned()]);
    p.rate_limits.push(RateLimitIr {
        name: "per-client".into(),
        key: RateLimitKey::ClientIp,
        requests: 100,
        period_ms: 1000,
        burst: 200,
    });
    p.virtual_patches.push(VirtualPatchIr {
        id: "vp-2026-0042".into(),
        comment: "until the fix ships".into(),
        owner: Some("team-orders".into()),
        expires: Some("2027-01-31T00:00:00Z".parse().unwrap()),
        stage: PatchStage::Block,
        rule: RuleIr {
            id: "vp-2026-0042".into(),
            family: Family::Custom,
            paranoia: 1,
            severity: RuleSeverity::Critical,
            targets: vec!["body.names".into()],
            transforms: vec!["lowercase".into()],
            r#match: MatchIr {
                op: Operator::Contains("__proto__".into()),
                prefilter: vec![],
            },
            tags: vec![],
            engine: RegexEngine::Linear,
        },
        scope: None,
    });
    p
}

fn obj(schema: Schema) -> SchemaNode {
    SchemaNode::Schema(Box::new(schema))
}

fn sample_spec() -> ApiSpec {
    ApiSpec {
        name: "orders".into(),
        source_digest: digest_of("spec"),
        version: SpecVersion::Oas31,
        servers: vec![ServerBinding {
            hosts: vec!["api.example.com".into()],
            base_path: "/api".into(),
            match_hosts: false,
        }],
        operations: vec![Operation {
            id: "createOrder".into(),
            method: Method::Post,
            template: "/orders/{id}".into(),
            params: vec![Param {
                name: "id".into(),
                location: ParamIn::Path,
                required: true,
                style: Style::Simple,
                explode: false,
                schema: SchemaId(1),
                allow_empty: false,
                allow_reserved: false,
            }],
            body: Some(RequestBodyIr {
                required: true,
                content: vec![(MediaRange::parse("application/json").unwrap(), SchemaId(0))],
            }),
            security: vec![vec![SecurityReq {
                scheme: "apiKey".into(),
            }]],
            ext: FastwafExt::default(),
        }],
        schemas: vec![
            obj(Schema {
                types: TypeSet::OBJECT,
                object: Some(ObjectC {
                    properties: BTreeMap::from([
                        ("name".to_owned(), SchemaId(2)),
                        ("self".to_owned(), SchemaId(0)),
                    ]),
                    required: BTreeSet::from(["name".to_owned()]),
                    additional: Additional::Deny,
                    ..ObjectC::default()
                }),
                ..Schema::default()
            }),
            obj(Schema {
                types: TypeSet::STRING,
                string: Some(StringC {
                    format: Some(Format::Uuid),
                    ..StringC::default()
                }),
                ..Schema::default()
            }),
            obj(Schema {
                types: TypeSet::STRING.union(TypeSet::NULL),
                string: Some(StringC {
                    max_len: Some(64),
                    pattern: Some(PatternId(0)),
                    ..StringC::default()
                }),
                free_text: true,
                ..Schema::default()
            }),
        ],
        patterns: vec!["^[a-z]+$".into()],
        security_schemes: vec![SecuritySchemeIr {
            name: "apiKey".into(),
            location: ParamIn::Header,
            key: "x-api-key".into(),
        }],
    }
}

#[test]
fn golden_canonical_bytes_and_digest() {
    let origin = PolicyOrigin {
        key: PolicyKey::new("shop", "orders-api"),
        uid: "3f9a".into(),
        generation: 4,
        level: Level::RouteRule,
    };
    let bytes = origin.canonical_bytes().unwrap();
    assert_eq!(
        bytes,
        br#"{"generation":4,"key":{"name":"orders-api","namespace":"shop"},"level":"routeRule","uid":"3f9a"}"#
    );
    assert_eq!(
        origin.digest().unwrap().to_string(),
        "sha256:69eb946e261432c346be5f850a40f3676f8821ce3dfa53ae916c479b976e4ae2"
    );
}

#[test]
fn patch_scope_is_left_out_when_absent_and_round_trips() {
    let p = sample_policy();
    let unscoped = p.canonical_bytes().unwrap();
    assert!(
        !String::from_utf8_lossy(&unscoped).contains("\"scope\""),
        "an unscoped patch keeps its canonical bytes and digest"
    );
    let mut scoped = p.clone();
    scoped.virtual_patches[0].scope = Some(PatchScopeIr {
        methods: vec!["POST".into()],
        paths: vec![PathMatchIr {
            r#type: PathMatchType::PathPrefix,
            value: "/admin".into(),
        }],
    });
    let bytes = scoped.canonical_bytes().unwrap();
    assert!(String::from_utf8_lossy(&bytes).contains(
        r#""scope":{"methods":["POST"],"paths":[{"type":"PathPrefix","value":"/admin"}]}"#
    ));
    assert_ne!(scoped.digest().unwrap(), p.digest().unwrap());
    let back: PolicyIr = from_canonical_slice(&bytes).unwrap();
    assert_eq!(back, scoped);
    assert!(scoped.validate().is_empty(), "{:?}", scoped.validate());
    scoped.virtual_patches[0].scope = Some(PatchScopeIr {
        methods: vec!["post".into()],
        paths: vec![],
    });
    let pointers: Vec<String> = scoped
        .validate()
        .into_iter()
        .filter_map(|d| d.pointer)
        .collect();
    assert_eq!(pointers, ["/virtualPatches/0/scope/methods/0"]);
    scoped.virtual_patches[0].scope = Some(PatchScopeIr::default());
    let pointers: Vec<String> = scoped
        .validate()
        .into_iter()
        .filter_map(|d| d.pointer)
        .collect();
    assert_eq!(pointers, ["/virtualPatches/0/scope"]);
}

#[test]
fn canonical_is_stable_and_key_order_independent() {
    let p = sample_policy();
    let a = p.canonical_bytes().unwrap();
    let b = p.clone().canonical_bytes().unwrap();
    assert_eq!(a, b);
    assert_eq!(p.digest().unwrap(), Digest::sha256(&a));

    let mut value: serde_json::Value = serde_json::from_slice(&a).unwrap();
    let reordered = reverse_keys(&mut value);
    assert_ne!(reordered.as_bytes(), a.as_slice());
    assert_eq!(canonicalize_bytes(reordered.as_bytes()).unwrap(), a);
    let back: PolicyIr = serde_json::from_str(&reordered).unwrap();
    assert_eq!(back, p);
    assert_eq!(back.canonical_bytes().unwrap(), a);
}

fn reverse_keys(v: &mut serde_json::Value) -> String {
    fn write(v: &serde_json::Value, out: &mut String) {
        match v {
            serde_json::Value::Object(map) => {
                out.push_str("{ ");
                let mut keys: Vec<_> = map.keys().collect();
                keys.sort();
                keys.reverse();
                for (i, k) in keys.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    out.push_str(&serde_json::to_string(k).unwrap());
                    out.push_str(": ");
                    write(&map[*k], out);
                }
                out.push_str(" }");
            }
            serde_json::Value::Array(items) => {
                out.push('[');
                for (i, item) in items.iter().enumerate() {
                    if i > 0 {
                        out.push_str(", ");
                    }
                    write(item, out);
                }
                out.push(']');
            }
            other => out.push_str(&other.to_string()),
        }
    }
    let mut s = String::new();
    write(v, &mut s);
    s
}

#[test]
fn policy_field_spellings() {
    let v = serde_json::to_value(sample_policy()).unwrap();
    assert_eq!(v["mode"], "enforce-known");
    assert_eq!(v["failureMode"], "failClosed");
    assert_eq!(v["body"]["mode"], "bufferedPartial");
    assert_eq!(
        v["staticRules"][0]["match"]["sourceCIDRs"][0],
        "203.0.113.0/24"
    );
    assert_eq!(v["staticRules"][0]["match"]["paths"][0]["type"], "Exact");
    assert_eq!(v["rateLimits"][0]["key"], "clientIP");
    assert_eq!(v["signatures"]["families"]["php"], false);
    assert_eq!(v["virtualPatches"][0]["expires"], "2027-01-31T00:00:00Z");
    assert_eq!(
        v["virtualPatches"][0]["rule"]["match"]["contains"],
        "__proto__"
    );
    assert!(v["api"].is_null());
}

#[test]
fn default_policy_validates_and_ranges_are_checked() {
    assert!(
        sample_policy().validate().is_empty(),
        "{:?}",
        sample_policy().validate()
    );
    let mut p = sample_policy();
    p.block_response.status = 503;
    p.shadow = true;
    p.signatures.blocking_pl = 3;
    p.signatures.detection_pl = 2;
    p.timeouts.message_timeout_ms = 10;
    p.limits.json.max_depth = 300;
    p.exclusions.push(ExclusionIr {
        name: String::new(),
        comment: String::new(),
        rule_ids: vec![],
        tags: vec![],
        operations: vec![],
        paths: vec![],
        fields: vec![],
    });
    let diags = p.validate();
    let pointers: Vec<_> = diags.iter().filter_map(|d| d.pointer.as_deref()).collect();
    for expected in [
        "/blockResponse/status",
        "/shadow",
        "/signatures/blockingPl",
        "/timeouts/messageTimeoutMs",
        "/limits/json/maxDepth",
        "/exclusions/0/name",
        "/exclusions/0/comment",
    ] {
        assert!(
            pointers.contains(&expected),
            "{expected} missing in {pointers:?}"
        );
    }
    assert!(
        diags
            .iter()
            .all(|d| d.is_error() && d.code == codes::POLICY_INVALID)
    );
}

#[test]
fn api_spec_validates() {
    let spec = sample_spec();
    assert!(spec.validate().is_empty(), "{:?}", spec.validate());
    let model = ApiModel { specs: vec![spec] };
    assert!(model.validate().is_empty());
    let back: ApiModel = from_canonical_slice(&model.canonical_bytes().unwrap()).unwrap();
    assert_eq!(back, model);
}

#[test]
fn dangling_indexes_are_reported() {
    let mut spec = sample_spec();
    spec.operations[0].params[0].schema = SchemaId(9);
    if let SchemaNode::Schema(s) = &mut spec.schemas[0] {
        s.all_of.push(SchemaId(77));
    }
    if let SchemaNode::Schema(s) = &mut spec.schemas[2]
        && let Some(st) = s.string.as_mut()
    {
        st.pattern = Some(PatternId(5));
    }
    spec.operations[0].security[0][0].scheme = "missing".into();
    let diags = spec.validate();
    let codes_seen: Vec<_> = diags.iter().map(|d| d.code).collect();
    assert_eq!(
        codes_seen
            .iter()
            .filter(|c| **c == codes::IR_SCHEMA_INDEX)
            .count(),
        2
    );
    assert!(codes_seen.contains(&codes::IR_PATTERN_INDEX));
    assert!(codes_seen.contains(&codes::IR_INVALID));
    assert!(
        diags
            .iter()
            .any(|d| d.pointer.as_deref() == Some("/operations/0/params/0/schema"))
    );
}

fn chain(len: usize, cyclic: bool) -> Vec<SchemaNode> {
    (0..len)
        .map(|i| {
            let next = if i + 1 < len {
                Some(SchemaId(i as u32 + 1))
            } else if cyclic {
                Some(SchemaId(0))
            } else {
                None
            };
            obj(Schema {
                types: TypeSet::ARRAY,
                array: next.map(|n| ArrayC {
                    items: Some(n),
                    ..ArrayC::default()
                }),
                ..Schema::default()
            })
        })
        .collect()
}

#[test]
fn depth_budget() {
    assert_eq!(max_reference_depth(&chain(64, false), &[SchemaId(0)]), 64);
    assert_eq!(max_reference_depth(&chain(10, true), &[SchemaId(0)]), 10);
    assert_eq!(
        max_reference_depth(&chain(200_000, false), &[SchemaId(0)]),
        200_000
    );

    let mut spec = sample_spec();
    let base = spec.schemas.len() as u32;
    spec.schemas
        .extend(chain(65, false).into_iter().map(|n| match n {
            SchemaNode::Schema(mut s) => {
                if let Some(a) = s.array.as_mut() {
                    a.items = a.items.map(|i| SchemaId(i.0 + base));
                }
                SchemaNode::Schema(s)
            }
            other => other,
        }));
    spec.operations[0].params[0].schema = SchemaId(base);
    let diags = spec.validate();
    assert!(
        diags.iter().any(|d| d.code == codes::SPEC_DEPTH),
        "{diags:?}"
    );

    let mut cyclic = sample_spec();
    cyclic.schemas = chain(3, true);
    cyclic.operations[0].params[0].schema = SchemaId(0);
    cyclic.operations[0].body = None;
    cyclic.patterns.clear();
    assert!(cyclic.validate().is_empty(), "{:?}", cyclic.validate());
}

#[test]
fn budgets_and_lexical_numbers() {
    let mut spec = sample_spec();
    spec.patterns.push("a".repeat(5000));
    spec.schemas.push(obj(Schema {
        number: Some(NumberC {
            minimum: Some(NumericBound {
                value: "1.5".into(),
                exclusive: true,
            }),
            maximum: Some(NumericBound {
                value: "NaN".into(),
                exclusive: false,
            }),
            multiple_of: None,
        }),
        enum_values: Some(vec![JsonLiteral::Number("01".into())]),
        ..Schema::default()
    }));
    let diags = spec.validate();
    let codes_seen: Vec<_> = diags.iter().map(|d| d.code).collect();
    assert!(codes_seen.contains(&codes::SPEC_PATTERN_REJECTED));
    assert_eq!(
        codes_seen
            .iter()
            .filter(|c| **c == codes::IR_INVALID)
            .count(),
        2
    );

    let limits = ApiLimits {
        max_operations: 0,
        ..ApiLimits::default()
    };
    let model = ApiModel {
        specs: vec![sample_spec()],
    };
    assert!(
        model
            .validate_with(&limits)
            .iter()
            .any(|d| d.code == codes::SPEC_OPERATIONS)
    );
}

#[test]
fn objects_round_trip() {
    let table = BindingTableIr {
        routes: vec![RouteBindingIr {
            kind: fastwaf_core::RouteKind::HttpRoute,
            namespace: "shop".into(),
            name: "orders".into(),
            rule: None,
            policy: digest_of("p1"),
        }],
        glue: vec![
            GlueBindingIr {
                forward_source: Some(ForwardSource::XForwardedHeaders),
                ..GlueBindingIr::new(
                    "shop",
                    "fastwaf-orders-api",
                    fastwaf_core::GatewayKind::Traefik,
                    "Middleware",
                    digest_of("p2"),
                )
            },
            GlueBindingIr {
                policy: None,
                gateway: Some("public".into()),
                envoy_routes: vec![
                    EnvoyRouteIr {
                        name: "shop.orders.0".into(),
                        listeners: vec!["https".into()],
                        hosts: vec!["shop.example.com".into()],
                        route: Some(RouteRefIr {
                            kind: fastwaf_core::RouteKind::GrpcRoute,
                            namespace: "shop".into(),
                            name: "orders".into(),
                            rule: Some(0),
                        }),
                        policy: RoutePolicyIr::Policy(digest_of("p3")),
                    },
                    EnvoyRouteIr {
                        name: "api".into(),
                        listeners: vec!["https".into()],
                        hosts: vec!["*".into()],
                        route: None,
                        policy: RoutePolicyIr::NoPolicy,
                    },
                ],
                ..GlueBindingIr::new(
                    "infra",
                    "fastwaf-public",
                    fastwaf_core::GatewayKind::Istio,
                    "EnvoyFilter",
                    digest_of("p2"),
                )
            },
        ],
        unmapped: UnmappedBindingIr {
            action: UnmappedAction::Baseline,
            policy: Some(digest_of("base")),
        },
    };
    let v = serde_json::to_value(&table).unwrap();
    assert_eq!(v["routes"][0]["kind"], "HTTPRoute");
    assert!(v["routes"][0]["rule"].is_null());
    assert_eq!(v["glue"][0]["gatewayKind"], "traefik");
    assert_eq!(v["glue"][0]["forwardSource"], "xForwardedHeaders");
    assert!(v["glue"][0].get("envoyRoutes").is_none());
    assert_eq!(v["glue"][1]["envoyRoutes"][1]["policy"], "noPolicy");
    assert_eq!(table.policy_digests().count(), 4);
    let back: BindingTableIr = from_canonical_slice(&table.canonical_bytes().unwrap()).unwrap();
    assert_eq!(back, table);

    let ext = ExtensionIr {
        plugin: "response-validation".into(),
        version: 1,
        config: serde_json::json!({"b": 1, "a": [1.5, "x"]}),
    };
    assert_eq!(
        ext.canonical_bytes().unwrap(),
        br#"{"config":{"a":[1.5,"x"],"b":1},"plugin":"response-validation","version":1}"#
    );
}

fn arb_literal() -> impl Strategy<Value = JsonLiteral> {
    let leaf = prop_oneof![
        Just(JsonLiteral::Null),
        any::<bool>().prop_map(JsonLiteral::Bool),
        (any::<i64>(), proptest::option::of(0_u32..1000)).prop_map(|(i, f)| JsonLiteral::Number(
            match f {
                Some(f) => format!("{i}.{f}"),
                None => i.to_string(),
            }
        )),
        ".{0,12}".prop_map(JsonLiteral::String),
    ];
    leaf.prop_recursive(4, 32, 4, |inner| {
        prop_oneof![
            proptest::collection::vec(inner.clone(), 0..4).prop_map(JsonLiteral::Array),
            proptest::collection::btree_map(".{0,6}", inner, 0..4).prop_map(JsonLiteral::Object),
        ]
    })
}

fn arb_id() -> impl Strategy<Value = SchemaId> {
    (0_u32..50).prop_map(SchemaId)
}

fn arb_schema() -> impl Strategy<Value = Schema> {
    (
        (0_u8..128).prop_map(|b| TypeSet::from_bits(b).unwrap_or_default()),
        proptest::option::of(proptest::collection::vec(arb_literal(), 0..3)),
        proptest::option::of(arb_literal()),
        proptest::option::of((
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>()),
            proptest::option::of((0_u32..10).prop_map(PatternId)),
            proptest::option::of(proptest::sample::select(Format::ALL.to_vec())),
        )),
        proptest::option::of((
            proptest::option::of(arb_id()),
            proptest::collection::vec(arb_id(), 0..3),
            any::<bool>(),
        )),
        proptest::option::of((
            proptest::collection::btree_map("[a-z\u{e9}]{0,6}", arb_id(), 0..4),
            proptest::collection::btree_set("[a-z]{0,6}", 0..3),
            prop_oneof![
                Just(Additional::Allow),
                Just(Additional::Deny),
                arb_id().prop_map(Additional::Schema)
            ],
        )),
        proptest::collection::vec(arb_id(), 0..3),
        proptest::option::of(arb_id()),
        any::<(bool, bool, bool, bool)>(),
    )
        .prop_map(
            |(types, enums, cv, string, array, object, all_of, not, flags)| Schema {
                types,
                enum_values: enums,
                const_value: cv,
                string: string.map(|(min_len, max_len, pattern, format)| StringC {
                    min_len,
                    max_len,
                    pattern,
                    format,
                }),
                number: None,
                array: array.map(|(items, prefix_items, unique_items)| ArrayC {
                    items,
                    prefix_items,
                    min_items: None,
                    max_items: None,
                    unique_items,
                }),
                object: object.map(|(properties, required, additional)| ObjectC {
                    properties,
                    required,
                    additional,
                    ..ObjectC::default()
                }),
                all_of,
                any_of: Vec::new(),
                one_of: Vec::new(),
                not,
                read_only: flags.0,
                write_only: flags.1,
                free_text: flags.2,
                sensitive: flags.3,
                ..Schema::default()
            },
        )
}

fn arb_node() -> impl Strategy<Value = SchemaNode> {
    prop_oneof![
        1 => Just(SchemaNode::True),
        1 => Just(SchemaNode::False),
        6 => arb_schema().prop_map(|s| SchemaNode::Schema(Box::new(s))),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(128))]

    #[test]
    fn schema_arena_canonical_round_trip(nodes in proptest::collection::vec(arb_node(), 0..8)) {
        let bytes = nodes.canonical_bytes().unwrap();
        let back: Vec<SchemaNode> = from_canonical_slice(&bytes).unwrap();
        prop_assert_eq!(&back, &nodes);
        prop_assert_eq!(back.canonical_bytes().unwrap(), bytes.clone());
        prop_assert_eq!(canonicalize_bytes(&bytes).unwrap(), bytes);
    }

    #[test]
    fn policy_canonical_round_trip(
        threshold in 1_u32..1000,
        disabled in proptest::collection::btree_set("[0-9]{6}", 0..5),
        families in proptest::collection::btree_map(
            proptest::sample::select(vec![Family::Php, Family::Java, Family::Sqli, Family::Xss]),
            any::<bool>(),
            0..4,
        ),
        names in proptest::collection::vec("[a-z-]{1,12}", 0..4),
        permille in 0_u16..=1000,
    ) {
        let mut p = sample_policy();
        p.signatures.threshold = threshold;
        p.signatures.disabled_rules = disabled;
        p.signatures.families = families;
        p.audit.allow_sample_permille = permille;
        p.exclusions = names.iter().map(|n| ExclusionIr {
            name: n.clone(),
            comment: n.clone(),
            rule_ids: vec![n.clone()],
            tags: vec![],
            operations: vec![n.clone()],
            paths: vec![],
            fields: vec![],
        }).collect();
        let bytes = p.canonical_bytes().unwrap();
        let back: PolicyIr = from_canonical_slice(&bytes).unwrap();
        prop_assert_eq!(&back, &p);
        prop_assert_eq!(back.digest().unwrap(), p.digest().unwrap());
    }
}
