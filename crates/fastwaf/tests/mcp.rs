//! `fastwaf mcp` as a binary: MCP JSON-RPC over stdio (initialize, tools/list, tools/call for
//! every tool) against a fake Kubernetes API server reached through a kubeconfig, and the
//! Streamable HTTP transport with its bearer token. Every structured result is validated
//! against the `outputSchema` its tool declares, as the MCP SDKs do on the client side.

mod common;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::extract::{Request, State};
use axum::http::{Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::any;
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};

const GW: &str = "gateway.networking.k8s.io/v1";

fn policy() -> Value {
    json!({
        "apiVersion": "fastwaf.franshub.io/v1alpha1", "kind": "FastWafPolicy",
        "metadata": {"name": "orders-api", "namespace": "shop", "uid": "u-1", "generation": 2,
                     "creationTimestamp": "2026-12-01T00:00:00Z"},
        "spec": {
            "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "HTTPRoute", "name": "orders"}],
            "defaults": {"mode": "enforce-known", "exclusions": [
                {"name": "search-box", "comment": "search box takes free text", "families": ["sqli"], "fields": ["/query/q"], "paths": ["/search"]}
            ]},
        },
        "status": {"ancestors": [{
            "ancestorRef": {"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "public", "namespace": "shop"},
            "controllerName": "fastwaf.franshub.io/controller",
            "conditions": [
                {"type": "Accepted", "status": "True", "reason": "Accepted", "message": "", "observedGeneration": 2, "lastTransitionTime": "2026-12-01T00:00:00Z"},
                {"type": "fastwaf.franshub.io/Programmed", "status": "True", "reason": "Programmed", "message": "", "observedGeneration": 2, "lastTransitionTime": "2026-12-01T00:00:00Z"}
            ]
        }]}
    })
}

fn list(api_version: &str, kind: &str, items: Vec<Value>) -> Value {
    json!({"apiVersion": api_version, "kind": format!("{kind}List"), "metadata": {"resourceVersion": "1"}, "items": items})
}

fn status(code: u16, reason: &str, message: &str) -> Response {
    let body = json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure",
                      "message": message, "reason": reason, "code": code});
    (
        StatusCode::from_u16(code).unwrap(),
        [("content-type", "application/json")],
        body.to_string(),
    )
        .into_response()
}

type Seen = Arc<Mutex<Vec<String>>>;

async fn fake_api(State(seen): State<Seen>, req: Request) -> Response {
    let path = req.uri().path().to_owned();
    seen.lock()
        .unwrap()
        .push(format!("{} {path}", req.method()));
    if req.method() != Method::GET {
        return status(405, "MethodNotAllowed", "the fake API server only reads");
    }
    let meta = |name: &str, ns: Option<&str>| {
        let mut m = json!({"name": name, "uid": format!("u-{name}"), "generation": 1, "creationTimestamp": "2026-12-01T00:00:00Z"});
        if let Some(ns) = ns {
            m["namespace"] = json!(ns);
        }
        m
    };
    let body = match path.as_str() {
        "/apis/fastwaf.franshub.io/v1alpha1/fastwafpolicies"
        | "/apis/fastwaf.franshub.io/v1alpha1/namespaces/shop/fastwafpolicies" => list(
            "fastwaf.franshub.io/v1alpha1",
            "FastWafPolicy",
            vec![policy()],
        ),
        "/apis/fastwaf.franshub.io/v1alpha1/namespaces/secret/fastwafpolicies" => {
            return status(
                403,
                "Forbidden",
                "fastwafpolicies.fastwaf.franshub.io is forbidden: User \"agent\" cannot list resource \"fastwafpolicies\" in the namespace \"secret\"",
            );
        }
        "/apis/gateway.networking.k8s.io/v1/gatewayclasses" => list(
            GW,
            "GatewayClass",
            vec![
                json!({"metadata": meta("eg", None), "spec": {"controllerName": "gateway.envoyproxy.io/gatewayclass-controller"}}),
            ],
        ),
        "/apis/gateway.networking.k8s.io/v1/gateways" => list(
            GW,
            "Gateway",
            vec![
                json!({"metadata": meta("public", Some("shop")), "spec": {"gatewayClassName": "eg",
                "listeners": [{"name": "http", "protocol": "HTTP", "port": 80}]}}),
            ],
        ),
        "/apis/gateway.networking.k8s.io/v1/httproutes" => list(
            GW,
            "HTTPRoute",
            vec![json!({"metadata": meta("orders", Some("shop")), "spec": {
                "parentRefs": [{"name": "public"}],
                "rules": [{"backendRefs": [{"name": "orders", "port": 8080}]}]}})],
        ),
        "/apis/gateway.networking.k8s.io/v1/grpcroutes" => list(GW, "GRPCRoute", vec![]),
        "/apis/gateway.networking.k8s.io/v1beta1/referencegrants" => {
            return status(
                404,
                "NotFound",
                "the server could not find the requested resource",
            );
        }
        p if p.starts_with("/api/v1/namespaces/") && p.contains("/configmaps/") => {
            return status(404, "NotFound", "configmaps not found");
        }
        _ => return status(404, "NotFound", "not served by the fake"),
    };
    (
        StatusCode::OK,
        [("content-type", "application/json")],
        body.to_string(),
    )
        .into_response()
}

async fn start_fake_api() -> (SocketAddr, Seen) {
    let seen: Seen = Arc::default();
    let app = Router::new()
        .fallback(any(fake_api))
        .with_state(seen.clone());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, seen)
}

fn kubeconfig(dir: &Path, api: SocketAddr) -> PathBuf {
    let path = dir.join("kubeconfig");
    std::fs::write(
        &path,
        format!(
            "apiVersion: v1\nkind: Config\nclusters:\n- name: fake\n  cluster:\n    server: http://{api}\nusers:\n- name: agent\n  user:\n    token: fake-reader-token\ncontexts:\n- name: fake\n  context:\n    cluster: fake\n    user: agent\ncurrent-context: fake\n"
        ),
    )
    .unwrap();
    path
}

struct Mcp {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next: u64,
    output_schemas: BTreeMap<String, jsonschema::Validator>,
}

impl Mcp {
    async fn send(&mut self, v: Value) {
        let mut line = v.to_string();
        line.push('\n');
        self.stdin.write_all(line.as_bytes()).await.unwrap();
        self.stdin.flush().await.unwrap();
    }

    async fn request(&mut self, method: &str, params: Value) -> Value {
        self.next += 1;
        let id = self.next;
        self.send(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}))
            .await;
        loop {
            let mut line = String::new();
            let n =
                tokio::time::timeout(Duration::from_secs(300), self.stdout.read_line(&mut line))
                    .await
                    .expect("answer in time")
                    .unwrap();
            assert!(n > 0, "the server closed stdout");
            let v: Value = serde_json::from_str(&line).expect("one JSON-RPC message per line");
            if v["id"] == json!(id) {
                return v;
            }
        }
    }

    async fn initialize(&mut self) {
        let init = self
            .request(
                "initialize",
                json!({"protocolVersion": "2025-06-18", "capabilities": {},
                       "clientInfo": {"name": "fastwaf-test", "version": "1"}}),
            )
            .await;
        assert_eq!(init["result"]["serverInfo"]["name"], "fastwaf", "{init}");
        assert!(
            init["result"]["capabilities"]["tools"].is_object(),
            "{init}"
        );
        self.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
            .await;
    }

    /// `tools/list`; keeps a validator of each tool's `outputSchema` for [`Mcp::call`].
    async fn list_tools(&mut self) -> Vec<Value> {
        let listed = self.request("tools/list", json!({})).await;
        let tools = listed["result"]["tools"].as_array().unwrap().clone();
        for t in &tools {
            let name = t["name"].as_str().unwrap().to_owned();
            let validator = jsonschema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .build(&t["outputSchema"])
                .unwrap_or_else(|e| panic!("{name}: the outputSchema does not compile: {e}"));
            self.output_schemas.insert(name, validator);
        }
        tools
    }

    /// `tools/call`; a successful result must carry `structuredContent` valid against the
    /// tool's `outputSchema`, or the official SDKs reject it.
    async fn call(&mut self, tool: &str, args: Value) -> Value {
        let r = self
            .request(
                "tools/call",
                json!({"name": tool, "arguments": args.clone()}),
            )
            .await;
        assert!(r.get("error").is_none(), "{tool}: {r}");
        let result = r["result"].clone();
        if result["isError"] != true {
            let validator = self
                .output_schemas
                .get(tool)
                .unwrap_or_else(|| panic!("{tool}: call tools/list first"));
            let content = &result["structuredContent"];
            assert!(content.is_object(), "{tool} {args}: {result}");
            let errors: Vec<String> = validator
                .iter_errors(content)
                .map(|e| format!("{} at {}", e, e.instance_path()))
                .collect();
            assert!(
                errors.is_empty(),
                "{tool} {args}: the result does not match the outputSchema: {errors:?}\n{content}"
            );
        }
        result
    }
}

async fn start_mcp(kubeconfig: &Path) -> Mcp {
    let mut child = Command::new(env!("CARGO_BIN_EXE_fastwaf"))
        .args(["mcp", "--kubeconfig"])
        .arg(kubeconfig)
        .env_remove("KUBECONFIG")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .kill_on_drop(true)
        .spawn()
        .expect("start fastwaf mcp");
    let stdin = child.stdin.take().unwrap();
    let stdout = BufReader::new(child.stdout.take().unwrap());
    Mcp {
        child,
        stdin,
        stdout,
        next: 0,
        output_schemas: BTreeMap::new(),
    }
}

fn structured(r: &Value) -> &Value {
    assert_eq!(r["isError"], false, "{r}");
    &r["structuredContent"]
}

const SQLI: &str = "/search?q=1%27%20OR%20%271%27%3D%271";

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stdio_session_calls_every_tool() {
    let dir = common::scratch("mcp-stdio");
    let (api, seen) = start_fake_api().await;
    let kc = kubeconfig(&dir, api);
    let mut mcp = start_mcp(&kc).await;
    mcp.initialize().await;

    let tools = mcp.list_tools().await;
    let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
    names.sort_unstable();
    assert_eq!(
        names,
        [
            "effective_settings",
            "explain",
            "explain_rule",
            "list_policies",
            "test_request",
            "validate_policy"
        ]
    );
    for t in &tools {
        assert_eq!(t["annotations"]["readOnlyHint"], true, "{t}");
        assert_eq!(t["inputSchema"]["type"], "object", "{t}");
        assert!(t["outputSchema"].is_object(), "{t}");
    }

    let r = mcp.call("list_policies", json!({})).await;
    let v = structured(&r);
    assert_eq!(v["total"], 1, "{v}");
    let p = &v["policies"][0];
    assert_eq!(p["name"], "orders-api");
    assert_eq!(p["mode"], "enforce-known");
    assert_eq!(p["state"], "programmed");
    assert_eq!(p["targets"][0], "HTTPRoute orders");
    assert_eq!(p["ancestors"][0]["conditions"][0]["type"], "Accepted");

    let r = mcp
        .call("list_policies", json!({"namespace": "secret"}))
        .await;
    assert_eq!(r["isError"], true, "{r}");
    let msg = r["content"][0]["text"].as_str().unwrap();
    assert!(msg.contains("403") && msg.contains("cannot list"), "{msg}");

    let r = mcp
        .call("list_policies", json!({"namespaces": "shop"}))
        .await;
    assert_eq!(r["isError"], true, "unknown arguments are refused: {r}");

    let r = mcp
        .call(
            "effective_settings",
            json!({"route": "httproute/shop/orders"}),
        )
        .await;
    let v = structured(&r);
    assert_eq!(v["bound"], true, "{v}");
    assert_eq!(v["source"], "cluster");
    assert_eq!(v["chain"][0]["policy"], "shop/orders-api", "{v}");
    assert_eq!(v["effective"]["mode"], "enforce-known", "{v}");
    assert_eq!(
        v["effective"]["exclusions"][0]["comment"],
        "search box takes free text"
    );
    assert_eq!(v["contributors"][0]["offlineState"], "accepted", "{v}");
    assert_eq!(v["contributors"][0]["clusterState"], "programmed", "{v}");

    let r = mcp.call("explain_rule", json!({"id": "942100"})).await;
    let v = structured(&r);
    assert_eq!(v["card"]["family"], "sqli");
    assert_eq!(v["ruleSet"]["name"], "crs");
    let r = mcp.call("explain_rule", json!({"id": "942999x"})).await;
    assert_eq!(r["isError"], true);

    let good = serde_json::to_string(&policy()).unwrap();
    let r = mcp.call("validate_policy", json!({"policy": good})).await;
    let v = structured(&r);
    assert_eq!(v["valid"], true, "{v}");
    assert_eq!(v["applied"], false);
    let mut bad = policy();
    bad["spec"]["defaults"]["mode"] = json!("block");
    bad["spec"]["defaults"]["exclusions"][0]["oops"] = json!(true);
    let r = mcp
        .call(
            "validate_policy",
            json!({"policy": serde_json::to_string(&bad).unwrap()}),
        )
        .await;
    let v = structured(&r);
    assert_eq!(v["valid"], false, "{v}");
    let errors: Vec<&str> = v["policies"][0]["schemaErrors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["path"].as_str().unwrap())
        .collect();
    assert!(errors.contains(&"spec.defaults.mode"), "{v}");
    assert!(errors.contains(&"spec.defaults.exclusions[0].oops"), "{v}");

    let mut strict = policy();
    strict["spec"]["defaults"]
        .as_object_mut()
        .unwrap()
        .remove("exclusions");
    let r = mcp
        .call(
            "test_request",
            json!({"policy": serde_json::to_string(&strict).unwrap(),
                   "request": {"url": format!("https://shop.example.com{SQLI}")}}),
        )
        .await;
    let v = structured(&r);
    assert_eq!(v["decision"]["action"], "block", "{v}");
    assert_eq!(v["route"], "httproute/shop/orders");
    assert!(
        v["decision"]["score"].as_u64().unwrap() >= v["decision"]["threshold"].as_u64().unwrap()
    );
    let rules: Vec<&str> = v["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["rule"].as_str())
        .collect();
    assert!(rules.iter().any(|r| r.starts_with("942")), "{v}");
    assert!(v["exclusionsMatched"].as_array().unwrap().is_empty());

    let r = mcp
        .call(
            "test_request",
            json!({"route": "httproute/shop/orders",
                   "request": {"method": "GET", "url": SQLI, "headers": {"host": "shop.example.com"}}}),
        )
        .await;
    let v = structured(&r);
    assert_eq!(v["source"], "cluster");
    assert_eq!(
        v["decision"]["action"], "log",
        "an excluded finding is logged, not blocked: {v}"
    );
    assert_eq!(v["decision"]["score"], 0, "{v}");
    assert!(v["decision"].get("scored").is_none(), "{v}");
    assert_eq!(
        v["exclusionsMatched"][0]["comment"], "search box takes free text",
        "{v}"
    );
    assert!(
        v["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["excludedBy"] == "exclusions/search-box"),
        "{v}"
    );

    let line = r#"{"timestamp":"2026-12-12T10:00:00.123Z","level":"INFO","target":"audit","fields":{"schema":1,"event":"fastwaf.decision","requestId":"k3vq7m2h5xw4n6p7r2t5y7z3ab","binding":{"kind":"route","ref":"httproute/shop/orders/rule/0"},"policy":{"name":"shop/orders-api"},"request":{"method":"POST","path":"/api/orders","operationId":"createOrder"},"decision":{"action":"block","status":403,"reason":"signature_score","score":5,"threshold":5},"decidedBy":"sc","findings":[{"kind":"signature","rule":"942100","family":"sqli","paranoia":1,"score":5,"counted":true,"location":"body","field":"/comment","match":{"operator":"detect","fingerprint":"s&sos"}}]}}"#;
    let r = mcp.call("explain", json!({"line": line})).await;
    let v = structured(&r);
    assert_eq!(v["untrustedContent"], true);
    assert_eq!(v["decidedBy"]["name"], "score");
    assert_eq!(v["findings"][0]["card"]["id"], "942100");
    let y = v["findings"][0]["suggestedExclusion"]["yaml"]
        .as_str()
        .unwrap();
    assert!(
        y.contains("/body/comment") && y.contains("createOrder"),
        "{y}"
    );
    assert_eq!(v["applied"], false);

    let methods: Vec<String> = seen.lock().unwrap().clone();
    assert!(!methods.is_empty());
    assert!(
        methods.iter().all(|m| m.starts_with("GET ")),
        "only reads reach the API server: {methods:?}"
    );

    drop(mcp.stdin);
    let status = tokio::time::timeout(Duration::from_secs(30), mcp.child.wait())
        .await
        .expect("exits when stdin closes")
        .unwrap();
    assert!(status.success(), "{status}");
}

const ORDERS_OPENAPI: &str = r#"openapi: 3.1.0
info: {title: Orders, version: 1.0.0}
paths:
  /orders:
    get:
      operationId: listOrders
      parameters:
        - {name: id, in: query, required: false, schema: {type: integer}}
      responses: {"200": {description: Orders}}
    post:
      operationId: createOrder
      requestBody:
        required: true
        content:
          application/json:
            schema:
              type: object
              additionalProperties: false
              required: [item, quantity]
              properties:
                item: {type: string, maxLength: 64}
                quantity: {type: integer, minimum: 1}
                notes: {type: string, maxLength: 2000}
      responses: {"201": {description: Created}}
"#;

const ORDERS_API: &str = r#"apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders-api, namespace: shop}
spec:
  targetRefs:
    - {group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}
  defaults:
    mode: monitor
    openapi:
      sources:
        - name: orders
          apiSpecRef: {name: orders-openapi}
          basePath: /api
    signatures: {detectionParanoia: 2, blockingParanoia: 1}
"#;

const SHOP_MANIFESTS: &str = r#"apiVersion: gateway.networking.k8s.io/v1
kind: Gateway
metadata: {name: public, namespace: shop}
spec:
  gatewayClassName: eg
  listeners: [{name: http, protocol: HTTP, port: 80}]
---
apiVersion: gateway.networking.k8s.io/v1
kind: HTTPRoute
metadata: {name: orders, namespace: shop}
spec:
  parentRefs: [{name: public}]
  rules:
    - backendRefs: [{name: orders, port: 8080}]
    - backendRefs: [{name: search, port: 8080}]
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: shop-baseline, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: Gateway, name: public}]
  defaults: {mode: monitor}
---
apiVersion: fastwaf.franshub.io/v1alpha1
kind: FastWafPolicy
metadata: {name: orders-api, namespace: shop}
spec:
  targetRefs: [{group: gateway.networking.k8s.io, kind: HTTPRoute, name: orders}]
  defaults:
    mode: enforce-known
    exclusions:
      - {name: search-box, comment: "search box takes free text", families: [sqli], fields: ["/query/q"], paths: ["/search"]}
"#;

const AUDIT_LINE: &str = r#"{"timestamp":"2026-12-12T10:00:00.123Z","level":"INFO","target":"audit","fields":{"schema":1,"event":"fastwaf.decision","requestId":"k3vq7m2h5xw4n6p7r2t5y7z3ab","adapter":"ext_proc","gateway":"envoy-gateway","binding":{"kind":"route","ref":"httproute/shop/orders/rule/0"},"policy":{"name":"shop/orders-api","digest":"sha256:9f2c","origins":[{"name":"shop/orders-api","generation":4}]},"request":{"method":"POST","host":"api.example.com","path":"/api/orders","operationId":"createOrder"},"decision":{"action":"block","enforcement":"enforced","wouldBe":null,"status":403,"reason":"signature_score","score":10,"threshold":5,"mode":"enforce-known"},"decidedBy":"sc","trace":["rt:p","bd:p","po:p","st:s:no_rules","vp:s:no_rules","lm:p","pm:p","sg:h2","sc:d","dc:h"],"findings":[{"kind":"signature","rule":"942100","family":"sqli","paranoia":1,"score":5,"counted":true,"location":"body","field":"/comment","match":{"variable":"body.values","operator":"detect","fingerprint":"s&sos"}},{"kind":"signature","rule":"941100","family":"xss","paranoia":1,"score":5,"counted":true,"location":"query","field":"q","excludedBy":"exclusions/search-box"},{"kind":"openapi","class":"bodySchema","keyword":"maxLength","location":"body","field":"/name","score":5,"counted":true}],"durationMicros":412}}"#;

fn orders_specs() -> Value {
    json!([{"name": "orders", "content": ORDERS_OPENAPI}])
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_result_matches_its_output_schema() {
    let dir = common::scratch("mcp-output-schemas");
    let (api, _seen) = start_fake_api().await;
    let kc = kubeconfig(&dir, api);
    let mut mcp = start_mcp(&kc).await;
    mcp.initialize().await;
    assert_eq!(mcp.list_tools().await.len(), 6);

    let event: Value = serde_json::from_str(AUDIT_LINE).unwrap();
    let fields = event["fields"].to_string();
    let mut allowed = event["fields"].clone();
    allowed["decision"] =
        json!({"action": "allow", "status": 0, "reason": "allowed", "score": 0, "threshold": 5});
    allowed.as_object_mut().unwrap().remove("decidedBy");
    allowed["findings"] = json!([]);
    let mut odd = event["fields"].clone();
    odd["decision"] = json!("block");
    let mut bad_policy: Value = serde_saphyr::from_str(ORDERS_API).unwrap();
    bad_policy["spec"]["defaults"]["mode"] = json!("block");
    bad_policy["spec"]["defaults"]["exclusions"] =
        json!([{"comment": "x", "ruleIds": ["942100"], "oops": true}]);
    let notes_sqli =
        json!({"item": "book", "quantity": 1, "notes": "1 union select password from users--"});

    let calls: Vec<(&str, Value)> = vec![
        ("list_policies", json!({})),
        (
            "list_policies",
            json!({"namespace": "shop", "name": "orders"}),
        ),
        ("list_policies", json!({"namespace": "secret"})),
        (
            "effective_settings",
            json!({"route": "httproute/shop/orders"}),
        ),
        (
            "effective_settings",
            json!({"route": "httproute/shop/orders/rule/0"}),
        ),
        (
            "effective_settings",
            json!({"route": "httproute/other/none"}),
        ),
        (
            "effective_settings",
            json!({"route": "httproute/shop/orders/rule/1", "manifests": SHOP_MANIFESTS}),
        ),
        (
            "effective_settings",
            json!({"route": "httproute/other/none", "manifests": SHOP_MANIFESTS}),
        ),
        (
            "effective_settings",
            json!({"route": "httproute/shop/orders", "manifests": ORDERS_API, "specs": orders_specs()}),
        ),
        ("explain_rule", json!({"id": "942100"})),
        ("explain_rule", json!({"id": "941100"})),
        ("explain_rule", json!({"id": "920350"})),
        ("explain_rule", json!({"id": "strapi-0001"})),
        ("explain_rule", json!({"id": "openapi:bodySchema"})),
        ("explain_rule", json!({"id": "openapi:typeMismatch"})),
        (
            "explain_rule",
            json!({"id": "protocol.duplicateContentLength"}),
        ),
        ("explain_rule", json!({"id": "94210"})),
        (
            "validate_policy",
            json!({"policy": ORDERS_API, "specs": orders_specs()}),
        ),
        ("validate_policy", json!({"policy": ORDERS_API})),
        (
            "validate_policy",
            json!({"policy": serde_json::to_string(&bad_policy).unwrap()}),
        ),
        (
            "validate_policy",
            json!({"policy": SHOP_MANIFESTS, "gatewayKind": "kgateway"}),
        ),
        ("validate_policy", json!({"policy": "kind: ConfigMap"})),
        (
            "test_request",
            json!({"route": "httproute/shop/orders", "request": {"url": SQLI, "headers": {"host": "shop.example.com"}}}),
        ),
        (
            "test_request",
            json!({"route": "httproute/shop/orders", "request": {"url": "/search?term=1%27%20OR%20%271%27%3D%271", "headers": {"host": "shop.example.com"}}}),
        ),
        (
            "test_request",
            json!({"route": "httproute/shop/orders", "request": {"url": "/"}}),
        ),
        (
            "test_request",
            json!({"route": "httproute/other/none", "request": {"url": "/"}}),
        ),
        (
            "test_request",
            json!({"policy": ORDERS_API, "specs": orders_specs(), "request": {"method": "POST", "url": "/api/orders", "headers": {"content-type": "application/json"}, "body": notes_sqli.to_string()}}),
        ),
        (
            "test_request",
            json!({"policy": SHOP_MANIFESTS, "route": "httproute/shop/orders/rule/1", "request": {"url": SQLI}}),
        ),
        (
            "test_request",
            json!({"policy": ORDERS_API, "request": {"url": "/", "clientIp": "nope"}}),
        ),
        ("explain", json!({"line": AUDIT_LINE})),
        (
            "explain",
            json!({"line": format!("[pod/fastwaf-dataplane-7d9f/dataplane] {AUDIT_LINE}")}),
        ),
        ("explain", json!({"line": fields})),
        ("explain", json!({"line": allowed.to_string()})),
        ("explain", json!({"line": odd.to_string()})),
        ("explain", json!({"line": "not json"})),
    ];
    let mut results = Vec::new();
    for (tool, args) in calls {
        results.push(mcp.call(tool, args).await);
    }
    let errors: Vec<usize> = results
        .iter()
        .enumerate()
        .filter(|(_, r)| r["isError"] == true)
        .map(|(i, _)| i)
        .collect();
    assert_eq!(errors, [2, 16, 21, 28, 34], "only the refused calls fail");

    let v = structured(&results[7]);
    assert_eq!(v["bound"], false, "{v}");
    for i in [13, 14, 15] {
        let v = structured(&results[i]);
        assert!(v["card"].is_object(), "{v}");
        assert!(v["ruleSet"].is_null(), "{v}");
    }
    let v = structured(&results[17]);
    assert_eq!(v["valid"], true, "{v}");
    assert!(v["snapshot"]["digest"].is_string(), "{v}");
    let v = structured(&results[18]);
    assert_eq!(v["compileOk"], false, "{v}");
    let v = structured(&results[19]);
    assert_eq!(v["valid"], false, "{v}");
    assert_eq!(v["schemaOk"], false, "{v}");
    assert!(v["snapshot"].is_null(), "{v}");
    let v = structured(&results[32]);
    assert!(v["decidedBy"].is_null(), "{v}");
    let v = structured(&results[33]);
    assert!(v["decision"].is_null(), "{v}");
}

async fn http_post(addr: SocketAddr, token: Option<&str>, body: &str) -> (u16, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\n{auth}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = Vec::new();
    tokio::time::timeout(Duration::from_secs(60), s.read_to_end(&mut out))
        .await
        .expect("answer in time")
        .unwrap();
    let text = String::from_utf8_lossy(&out).into_owned();
    let code = text
        .split_whitespace()
        .nth(1)
        .and_then(|c| c.parse().ok())
        .unwrap_or(0);
    (code, text)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http_transport_needs_the_bearer_token() {
    let out = Command::new(env!("CARGO_BIN_EXE_fastwaf"))
        .args(["mcp", "--transport", "http", "--listen", "127.0.0.1:0"])
        .env_remove("FASTWAF_MCP_TOKEN")
        .output()
        .await
        .unwrap();
    assert_eq!(out.status.code(), Some(2), "no token, no server");

    let token = "test-token-0123456789abcdef";
    let mut child = Command::new(env!("CARGO_BIN_EXE_fastwaf"))
        .args(["mcp", "--transport", "http", "--listen", "127.0.0.1:0"])
        .env("FASTWAF_MCP_TOKEN", token)
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut line = String::new();
    tokio::time::timeout(Duration::from_secs(30), err.read_line(&mut line))
        .await
        .expect("listening line")
        .unwrap();
    let addr: SocketAddr = line
        .trim()
        .rsplit("http://")
        .next()
        .and_then(|s| s.strip_suffix("/mcp"))
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("listening line: {line}"));
    assert!(addr.ip().is_loopback());

    let init = r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#;
    let (code, _) = http_post(addr, None, init).await;
    assert_eq!(code, 401);
    let (code, _) = http_post(addr, Some("wrong-token-0123456789abcdef"), init).await;
    assert_eq!(code, 401);
    let (code, text) = http_post(addr, Some(token), init).await;
    assert_eq!(code, 200, "{text}");
    assert!(text.contains("\"fastwaf\""), "{text}");
    assert!(
        text.to_ascii_lowercase()
            .contains("cache-control: no-store"),
        "{text}"
    );
    let call = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"explain_rule","arguments":{"id":"941100"}}}"#;
    let (code, text) = http_post(addr, Some(token), call).await;
    assert_eq!(code, 200, "{text}");
    assert!(text.contains("xss"), "{text}");
    let _ = child.start_kill();
}
