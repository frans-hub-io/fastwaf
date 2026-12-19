//! `fastwaf mcp` as a binary: MCP JSON-RPC over stdio (initialize, tools/list, tools/call for
//! every tool) against a fake Kubernetes API server reached through a kubeconfig, and the
//! Streamable HTTP transport with its bearer token.

mod common;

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
                {"comment": "search box takes free text", "families": ["sqli"], "fields": ["/query/q"], "paths": ["/search"]}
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

    async fn call(&mut self, tool: &str, args: Value) -> Value {
        let r = self
            .request("tools/call", json!({"name": tool, "arguments": args}))
            .await;
        assert!(r.get("error").is_none(), "{tool}: {r}");
        r["result"].clone()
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

    let init = mcp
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
    mcp.send(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .await;

    let listed = mcp.request("tools/list", json!({})).await;
    let tools = listed["result"]["tools"].as_array().unwrap();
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
    for t in tools {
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
            .any(|f| f["excludedBy"] == "exclusions/0"),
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
