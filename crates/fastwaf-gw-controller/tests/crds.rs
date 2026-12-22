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

#[test]
fn listener_policy_fields_are_the_ones_the_controller_reads() {
    let doc = crd("fastwaf-gateway-listenerpolicies.yaml");
    let spec = &schema(&doc)["properties"]["spec"]["properties"];
    assert_eq!(
        keys(&spec["limits"]["properties"]),
        [
            "allowCidrs",
            "connectionRatePerSource",
            "denyCidrs",
            "idleTimeoutMs",
            "maxConnections",
            "maxConnectionsPerSource",
            "maxSilentConnectionsPerSource",
            "socketBufferBytes",
            "writeStallTimeoutMs"
        ]
    );
    assert_eq!(
        keys(&spec["udp"]["properties"]),
        [
            "idleTimeoutMs",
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
        spec["udp"]["properties"]["maxUnconfirmedSessions"]["maximum"],
        fastwaf_gw_model::ir::MAX_UDP_SESSIONS
    );
    assert_eq!(
        spec["limits"]["properties"]["maxConnections"]["maximum"],
        fastwaf_gw_model::ir::MAX_LISTENER_CONNECTIONS
    );
    assert_eq!(
        spec["udp"]["properties"]["idleTimeoutMs"]["minimum"],
        fastwaf_gw_model::ir::MIN_UDP_IDLE_MS
    );
    assert_eq!(
        spec["udp"]["properties"]["idleTimeoutMs"]["maximum"],
        fastwaf_gw_model::ir::MAX_UDP_IDLE_MS
    );
    assert_eq!(
        spec["udp"]["properties"]["maxDatagramBytes"]["maximum"],
        fastwaf_gw_model::ir::MAX_UDP_DATAGRAM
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
