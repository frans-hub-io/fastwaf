//! The gateway CRDs in `deploy/crds` agree with what the controller and the policy compiler
//! accept: the topic filter and client pattern rules, and the field names the controller reads.

use std::path::PathBuf;

use fastwaf_gw_model::ir::{MqttPolicyIr, PolicyAction, TopicOperation, TopicRuleIr};
use fastwaf_gw_model::policy::compile_mqtt_policy;
use serde_json::Value;

fn crd(file: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../deploy/crds")
        .join(file);
    let text = std::fs::read_to_string(&path).unwrap();
    serde_saphyr::from_str(&text).unwrap()
}

fn schema(doc: &Value) -> &Value {
    &doc["spec"]["versions"][0]["schema"]["openAPIV3Schema"]
}

fn keys(v: &Value) -> Vec<String> {
    let mut k: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    k.sort();
    k
}

fn compiles(topic: &str, client: &str) -> bool {
    let ir = MqttPolicyIr {
        default: PolicyAction::Deny,
        clients: Default::default(),
        rules: vec![TopicRuleIr {
            name: "r".into(),
            action: PolicyAction::Allow,
            operations: vec![TopicOperation::Publish],
            topics: vec![topic.into()],
            clients: Some(vec![client.into()]),
        }],
        max_qos: 2,
        allow_retain: true,
        rate_limits: Vec::new(),
        audit: Default::default(),
        identity: None,
    };
    compile_mqtt_policy(&ir).is_ok()
}

#[test]
fn topic_and_client_patterns_match_the_policy_compiler() {
    let doc = crd("fastwaf-gateway-brokerpolicies.yaml");
    let rule = &schema(&doc)["properties"]["spec"]["properties"]["mqtt"]["properties"]["rules"]["items"]
        ["properties"];
    let topic = regex::Regex::new(rule["topics"]["items"]["pattern"].as_str().unwrap()).unwrap();
    let client = regex::Regex::new(rule["clients"]["items"]["pattern"].as_str().unwrap()).unwrap();
    let deep = vec!["a"; 64].join("/");
    let too_deep = vec!["a"; 65].join("/");
    let topics = [
        "t/#",
        "#",
        "+",
        "+/x",
        "a/+/b",
        "%c/x",
        "x/%u",
        "/",
        "a//b",
        "100%",
        "a%b/c",
        "sensors/%c/#",
        "$SYS/#",
        "a/#/b",
        "a+",
        "x%cy",
        "%%c",
        "a#",
        "#/a",
        "+a",
        "a/b+",
        "%u%c",
        "%",
        "%/c",
        "%cn",
        "devices/%cn/#",
        "%cn/%c/%u",
        "x%cny",
        "a/%cnx",
        "%cn%c",
        "%%cn",
        deep.as_str(),
        too_deep.as_str(),
    ];
    for t in topics {
        assert_eq!(
            topic.is_match(t),
            compiles(t, "c"),
            "topic {t:?}: the CRD pattern and the compiler disagree"
        );
    }
    for c in ["c", "c*", "*", "a*b", "**", "abc-1", "x*y*"] {
        assert_eq!(
            client.is_match(c),
            compiles("t", c),
            "client {c:?}: the CRD pattern and the compiler disagree"
        );
    }
}

/// The bounds of a duration, in milliseconds, from its CEL rule.
fn duration_bounds(field: &Value) -> (u64, u64) {
    let rule = field["x-kubernetes-validations"][0]["rule"]
        .as_str()
        .unwrap();
    let bound = |op: &str| {
        let text = rule
            .split_once(&format!("duration(self) {op} duration('"))?
            .1;
        fastwaf_controller::crd::parse_duration_ms(text.split_once('\'')?.0)
    };
    (bound(">=").unwrap_or(0), bound("<=").unwrap())
}

#[test]
fn listener_policy_fields_are_the_ones_the_controller_reads() {
    let doc = crd("fastwaf-gateway-listenerpolicies.yaml");
    let spec = &schema(&doc)["properties"]["spec"]["properties"];
    assert_eq!(
        keys(&spec["limits"]["properties"]),
        [
            "allowCIDRs",
            "connectionRatePerSource",
            "denyCIDRs",
            "idleTimeout",
            "maxConnections",
            "maxConnectionsPerSource",
            "maxMemoryPercentPerSource",
            "maxSilentConnectionsPerSource",
            "socketBufferBytes",
            "sourceRules",
            "writeStallTimeout"
        ]
    );
    assert_eq!(
        keys(&spec["udp"]["properties"]),
        [
            "idleTimeout",
            "maxDatagramBytes",
            "maxSessions",
            "maxSessionsPerSource",
            "maxUnconfirmedSessions",
            "replyAllowanceBytes",
            "replyRatio"
        ]
    );
    assert_eq!(
        spec["limits"]["properties"]["socketBufferBytes"]["minimum"],
        fastwaf_gw_model::ir::MIN_SOCKET_BUFFER_BYTES
    );
    assert_eq!(
        spec["limits"]["properties"]["socketBufferBytes"]["maximum"],
        fastwaf_gw_model::ir::MAX_SOCKET_BUFFER_BYTES
    );
    assert_eq!(
        spec["limits"]["properties"]["maxSilentConnectionsPerSource"]["maximum"],
        fastwaf_gw_model::ir::MAX_LISTENER_CONNECTIONS
    );
    assert_eq!(
        spec["limits"]["properties"]["sourceRules"]["maxItems"],
        fastwaf_gw_model::ir::MAX_SOURCE_RULES
    );
    assert_eq!(
        spec["udp"]["properties"]["maxUnconfirmedSessions"]["maximum"],
        fastwaf_gw_model::ir::MAX_UDP_SESSIONS
    );
    assert_eq!(
        spec["limits"]["properties"]["maxConnections"]["maximum"],
        fastwaf_gw_model::ir::MAX_LISTENER_CONNECTIONS
    );
    assert_eq!(
        duration_bounds(&spec["udp"]["properties"]["idleTimeout"]),
        (
            fastwaf_gw_model::ir::MIN_UDP_IDLE_MS.into(),
            fastwaf_gw_model::ir::MAX_UDP_IDLE_MS.into()
        )
    );
    assert_eq!(
        spec["udp"]["properties"]["maxDatagramBytes"]["maximum"],
        fastwaf_gw_model::ir::MAX_UDP_DATAGRAM
    );
}

#[test]
fn http_fields_have_the_bounds_of_the_model() {
    use fastwaf_gw_model::http as m;
    let doc = crd("fastwaf-gateway-listenerpolicies.yaml");
    let spec = &schema(&doc)["properties"]["spec"];
    assert_eq!(
        spec["x-kubernetes-validations"][0]["rule"],
        "has(self.limits) || has(self.udp) || has(self.http)"
    );
    let http = &spec["properties"]["http"]["properties"];
    let defaults = serde_json::to_value(m::HttpListenerIr::default()).unwrap();
    for part in ["timeouts", "http2", "headers"] {
        let mut model: Vec<String> = keys(&defaults[part])
            .iter()
            .map(|k| k.strip_suffix("Ms").unwrap_or(k).to_owned())
            .collect();
        model.sort();
        assert_eq!(keys(&http[part]["properties"]), model, "{part}");
    }
    let bound = |part: &str, field: &str, b: &str| http[part]["properties"][field][b].clone();
    for (part, field, min, max) in [
        (
            "http2",
            "maxConcurrentStreams",
            1,
            m::MAX_CONCURRENT_STREAMS,
        ),
        (
            "http2",
            "streamWindowBytes",
            m::MIN_HTTP2_WINDOW,
            m::MAX_HTTP2_WINDOW,
        ),
        (
            "http2",
            "maxFrameBytes",
            m::MIN_HTTP2_FRAME,
            m::MAX_HTTP2_FRAME,
        ),
        ("headers", "maxCount", 1, m::MAX_HEADER_COUNT),
        ("headers", "maxBytes", 1024, m::MAX_HEADER_BYTES),
        (
            "headers",
            "maxRequestLineBytes",
            256,
            m::MAX_REQUEST_LINE_BYTES,
        ),
    ] {
        assert_eq!(bound(part, field, "minimum"), min, "{field}");
        assert_eq!(bound(part, field, "maximum"), max, "{field}");
    }
    for (part, field, min, max) in [
        ("cache", "maxBytes", 1, m::MAX_CACHE_BYTES),
        (
            "http3",
            "maxConnections",
            1,
            m::MAX_HTTP3_CONNECTIONS.into(),
        ),
        (
            "http3",
            "maxConcurrentStreams",
            1,
            m::MAX_CONCURRENT_STREAMS.into(),
        ),
    ] {
        assert_eq!(bound(part, field, "minimum"), min, "{field}");
        assert_eq!(bound(part, field, "maximum"), max, "{field}");
    }
    assert_eq!(
        duration_bounds(&http["timeouts"]["properties"]["request"]),
        (0, m::MAX_HTTP_TIMEOUT_MS.into())
    );
    assert_eq!(
        duration_bounds(&http["cache"]["properties"]["maxTTL"]),
        (1000, u64::from(m::MAX_CACHE_TTL_SECONDS) * 1000)
    );
    let client = &http["clientAddress"]["properties"];
    assert_eq!(client["trustedProxies"]["maxItems"], m::MAX_TRUSTED_PROXIES);
    assert_eq!(client["trustedHops"]["maximum"], m::MAX_TRUSTED_HOPS);
}

#[test]
fn proxy_configs_are_namespaced_and_offer_the_known_service_types() {
    use fastwaf_gw_controller::params::{PROXY_CONFIG_KIND, SERVICE_TYPES};
    let doc = crd("fastwaf-gateway-proxyconfigs.yaml");
    assert_eq!(doc["spec"]["scope"], "Namespaced");
    assert_eq!(doc["spec"]["names"]["kind"], PROXY_CONFIG_KIND);
    let spec = &schema(&doc)["properties"]["spec"]["properties"];
    assert_eq!(keys(spec), ["maxima", "replicas", "resources", "service"]);
    assert_eq!(
        spec["service"]["properties"]["type"]["enum"],
        serde_json::json!(SERVICE_TYPES)
    );
}

#[test]
fn every_gateway_crd_reports_accepted_in_its_columns_and_status() {
    for file in [
        "fastwaf-gateway-brokerpolicies.yaml",
        "fastwaf-gateway-listenerpolicies.yaml",
        "fastwaf-gateway-listeneroverrides.yaml",
    ] {
        let doc = crd(file);
        let columns = doc["spec"]["versions"][0]["additionalPrinterColumns"]
            .as_array()
            .unwrap();
        assert!(
            columns.iter().any(|c| c["name"] == "Accepted"),
            "{file}: no Accepted column"
        );
        let conditions = &schema(&doc)["properties"]["status"]["properties"]["conditions"];
        assert_eq!(
            conditions["x-kubernetes-list-map-keys"][0], "type",
            "{file}"
        );
        assert_eq!(
            doc["spec"]["versions"][0]["subresources"]["status"],
            serde_json::json!({})
        );
    }
}

#[test]
fn route_policy_bounds_are_those_of_the_model() {
    use fastwaf_gw_model::http as m;
    let doc = crd("fastwaf-gateway-routepolicies.yaml");
    assert_eq!(
        doc["metadata"]["labels"]["gateway.networking.k8s.io/policy"],
        "direct"
    );
    let root = schema(&doc);
    let ancestors = &root["properties"]["status"]["properties"]["ancestors"];
    assert_eq!(
        ancestors["items"]["properties"]["conditions"]["x-kubernetes-list-map-keys"][0],
        "type"
    );
    let spec = &root["properties"]["spec"]["properties"];
    assert_eq!(
        keys(spec),
        [
            "authentication",
            "cache",
            "compression",
            "sessionAffinity",
            "targetRefs",
            "webSocket"
        ]
    );
    let ws = &spec["webSocket"]["properties"];
    assert_eq!(ws["maxMessageBytes"]["maximum"], m::MAX_WEBSOCKET_BYTES);
    let auth = &spec["authentication"]["properties"];
    let issuers = &auth["jwt"]["properties"]["issuers"];
    assert_eq!(issuers["maxItems"], m::MAX_JWT_ISSUERS);
    let issuer = &issuers["items"]["properties"];
    assert_eq!(
        duration_bounds(&issuer["clockSkew"]),
        (0, u64::from(m::MAX_CLOCK_SKEW_SECONDS) * 1000)
    );
    assert_eq!(
        issuer["jwks"]["properties"]["inline"]["maxLength"],
        fastwaf_gw_controller::MAX_INLINE_JWKS
    );
    for a in issuer["algorithms"]["items"]["enum"].as_array().unwrap() {
        serde_json::from_value::<m::JwtAlgorithmIr>(a.clone()).unwrap();
    }
    let session = duration_bounds(&auth["oidc"]["properties"]["sessionDuration"]);
    assert_eq!(session.1, u64::from(m::MAX_SESSION_SECONDS) * 1000);
    let affinity = &spec["sessionAffinity"]["properties"];
    assert_eq!(
        affinity["maxAgeSeconds"]["maximum"],
        m::MAX_AFFINITY_SECONDS
    );
    let external = &auth["external"]["properties"];
    assert_eq!(
        duration_bounds(&external["timeout"]).1,
        u64::from(m::MAX_EXTERNAL_TIMEOUT_MS)
    );
    for list in ["requestHeaders", "responseHeaders"] {
        assert_eq!(external[list]["maxItems"], m::MAX_FEATURE_LIST);
    }
}
