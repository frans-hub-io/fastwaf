//! envtest: the gateway controller against a local etcd and kube-apiserver, with exactly the
//! RBAC of `rbac::rbac_objects`. Covers the CRD validation of the FastWAF gateway kinds, listener
//! overrides (GW-15), listener policies and broker policy status.
//!
//! Gated: runs only when `FASTWAF_ENVTEST_DIR` (etcd, kube-apiserver) and
//! `FASTWAF_GATEWAY_API_CRDS` (the Gateway API standard-install YAML) are set. The PIDs of etcd
//! and kube-apiserver are written to `<CARGO_TARGET_TMPDIR>/gw-envtest-<pid>/pids` so a wrapper
//! can stop them if the test process is killed.

use std::net::{SocketAddr, TcpListener as StdListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

use chrono::{DateTime, SecondsFormat, Utc};
use fastwaf_gw_controller::{DataPlaneTemplate, GatewayControllerConfig, rbac};
use fastwaf_snapshot::TlsFiles;
use k8s_openapi::api::core::v1::Namespace;
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::{Api, ApiResource, DeleteParams, ListParams, Patch, PatchParams, PostParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use kube::core::{DynamicObject, GroupVersionKind};
use kube::{Client, Config};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio_util::sync::CancellationToken;

const CONTROLLER_NS: &str = "fastwaf-system";
const APP: &str = "app";
const WAIT: Duration = Duration::from_secs(60);
const CRD_PARSE_STACK: usize = 64 * 1024 * 1024;

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

struct Cluster {
    etcd: Child,
    apiserver: Child,
    dir: PathBuf,
    admin: Client,
    controller: Client,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for c in [&mut self.apiserver, &mut self.etcd] {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

fn openssl(args: &[&str], dir: &Path) {
    let ok = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .stderr(Stdio::null())
        .status()
        .unwrap()
        .success();
    assert!(ok, "openssl {args:?}");
}

fn token() -> String {
    let mut t = [0u8; 16];
    getrandom::fill(&mut t).unwrap();
    hex::encode(t)
}

async fn client_for(port: u16, ca: &Path, token: &str) -> Client {
    let kubeconfig = format!(
        "apiVersion: v1\nkind: Config\nclusters:\n  - name: envtest\n    cluster:\n      server: https://127.0.0.1:{port}\n      certificate-authority: {}\nusers:\n  - name: u\n    user:\n      token: {token}\ncontexts:\n  - name: envtest\n    context: {{cluster: envtest, user: u}}\ncurrent-context: envtest\n",
        ca.display()
    );
    let kc: Kubeconfig = serde_saphyr::from_str(&kubeconfig).unwrap();
    let config = Config::from_custom_kubeconfig(kc, &KubeConfigOptions::default())
        .await
        .unwrap();
    Client::try_from(config).unwrap()
}

impl Cluster {
    async fn start(bin: &Path) -> Cluster {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("gw-envtest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etcd")).unwrap();
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        openssl(&["genrsa", "-out", "sa.key", "2048"], &dir);
        openssl(&["rsa", "-pubout", "-in", "sa.key", "-out", "sa.pub"], &dir);
        let (admin_token, ctl_token) = (token(), token());
        let sa_user = format!("system:serviceaccount:{CONTROLLER_NS}:{}", rbac::NAME);
        std::fs::write(
            dir.join("tokens.csv"),
            format!(
                "{admin_token},envtest-admin,envtest-admin,system:masters\n{ctl_token},{sa_user},{sa_user},\"system:serviceaccounts,system:serviceaccounts:{CONTROLLER_NS},system:authenticated\"\n"
            ),
        )
        .unwrap();
        let (client_port, peer_port, secure_port) = (free_port(), free_port(), free_port());
        let etcd = Command::new(bin.join("etcd"))
            .arg("--data-dir")
            .arg(dir.join("etcd"))
            .args([
                "--name=default".to_owned(),
                format!("--listen-client-urls=http://127.0.0.1:{client_port}"),
                format!("--advertise-client-urls=http://127.0.0.1:{client_port}"),
                format!("--listen-peer-urls=http://127.0.0.1:{peer_port}"),
                format!("--initial-advertise-peer-urls=http://127.0.0.1:{peer_port}"),
                format!("--initial-cluster=default=http://127.0.0.1:{peer_port}"),
            ])
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(dir.join("etcd.log")).unwrap())
            .spawn()
            .unwrap();
        let apiserver = Command::new(bin.join("kube-apiserver"))
            .arg(format!("--etcd-servers=http://127.0.0.1:{client_port}"))
            .arg(format!("--cert-dir={}", dir.join("certs").display()))
            .arg(format!("--secure-port={secure_port}"))
            .args([
                "--bind-address=127.0.0.1",
                "--advertise-address=127.0.0.1",
                "--service-cluster-ip-range=10.96.0.0/16",
                "--service-account-issuer=https://kubernetes.default.svc",
                "--authorization-mode=RBAC",
                "--endpoint-reconciler-type=none",
                "--disable-admission-plugins=ServiceAccount",
            ])
            .arg(format!(
                "--service-account-key-file={}",
                dir.join("sa.pub").display()
            ))
            .arg(format!(
                "--service-account-signing-key-file={}",
                dir.join("sa.key").display()
            ))
            .arg(format!(
                "--token-auth-file={}",
                dir.join("tokens.csv").display()
            ))
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(dir.join("apiserver.log")).unwrap())
            .spawn()
            .unwrap();
        std::fs::write(
            dir.join("pids"),
            format!("{} {}\n", etcd.id(), apiserver.id()),
        )
        .unwrap();
        let crt = dir.join("certs/apiserver.crt");
        for _ in 0..240 {
            if crt.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let admin = client_for(secure_port, &crt, &admin_token).await;
        let controller = client_for(secure_port, &crt, &ctl_token).await;
        let cluster = Cluster {
            etcd,
            apiserver,
            dir,
            admin,
            controller,
        };
        let ns: Api<Namespace> = Api::all(cluster.admin.clone());
        for i in 0..240 {
            let ready = cluster
                .admin
                .request_text(http::Request::get("/readyz").body(Vec::new()).unwrap())
                .await
                .is_ok_and(|t| t.trim() == "ok");
            if ready && ns.list(&ListParams::default().limit(1)).await.is_ok() {
                return cluster;
            }
            if i == 239 {
                let log =
                    std::fs::read_to_string(cluster.dir.join("apiserver.log")).unwrap_or_default();
                let tail: String = log.lines().rev().take(20).collect::<Vec<_>>().join("\n");
                panic!("apiserver did not become ready:\n{tail}");
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        unreachable!()
    }
}

fn parse_documents(text: String) -> Vec<Value> {
    std::thread::Builder::new()
        .stack_size(CRD_PARSE_STACK)
        .spawn(move || {
            let docs: Vec<Value> = serde_saphyr::from_str_multiple(&text).unwrap();
            docs
        })
        .unwrap()
        .join()
        .unwrap()
}

async fn install_crds(client: &Client, files: &[PathBuf]) {
    let api: Api<CustomResourceDefinition> = Api::all(client.clone());
    let mut names = Vec::new();
    for f in files {
        let text = std::fs::read_to_string(f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
        for mut d in parse_documents(text) {
            if d.get("kind").and_then(Value::as_str) != Some("CustomResourceDefinition") {
                continue;
            }
            let name = d["metadata"]["name"].as_str().unwrap().to_owned();
            if let Some(m) = d.get_mut("metadata").and_then(Value::as_object_mut) {
                m.remove("creationTimestamp");
            }
            d.as_object_mut().unwrap().remove("status");
            api.patch(
                &name,
                &PatchParams::apply("fastwaf-envtest").force(),
                &Patch::Apply(&d),
            )
            .await
            .unwrap_or_else(|e| panic!("CRD {name} from {}: {e}", f.display()));
            names.push(name);
        }
    }
    for n in names {
        eventually(&format!("CRD {n} established"), || {
            let api = api.clone();
            let n = n.clone();
            async move {
                let c = api.get(&n).await.ok()?;
                c.status?
                    .conditions?
                    .iter()
                    .any(|c| c.type_ == "Established" && c.status == "True")
                    .then_some(())
            }
        })
        .await;
    }
}

async fn eventually<T, F, Fut>(what: &str, mut f: F) -> T
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Option<T>>,
{
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if let Some(v) = f().await {
            return v;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}"
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

fn resource_of(obj: &Value) -> ApiResource {
    let api_version = obj["apiVersion"].as_str().unwrap();
    let kind = obj["kind"].as_str().unwrap();
    let (group, version) = api_version.split_once('/').unwrap_or(("", api_version));
    let plural = match kind {
        "GatewayClass" => "gatewayclasses".to_owned(),
        "FastWafBrokerPolicy" => "fastwafbrokerpolicies".to_owned(),
        "FastWafListenerPolicy" => "fastwaflistenerpolicies".to_owned(),
        "FastWafListenerOverride" => "fastwaflisteneroverrides".to_owned(),
        k => format!("{}s", k.to_ascii_lowercase()),
    };
    ApiResource::from_gvk_with_plural(&GroupVersionKind::gvk(group, version, kind), &plural)
}

fn api_for(client: &Client, obj: &Value) -> Api<DynamicObject> {
    let ar = resource_of(obj);
    match obj["metadata"]["namespace"].as_str() {
        Some(ns) => Api::namespaced_with(client.clone(), ns, &ar),
        None => Api::all_with(client.clone(), &ar),
    }
}

async fn apply(client: &Client, obj: Value) {
    let name = obj["metadata"]["name"].as_str().unwrap().to_owned();
    api_for(client, &obj)
        .patch(
            &name,
            &PatchParams::apply("fastwaf-envtest").force(),
            &Patch::Apply(&obj),
        )
        .await
        .unwrap_or_else(|e| panic!("apply {name}: {e}"));
}

async fn create(client: &Client, obj: &Value) -> Result<(), String> {
    let o: DynamicObject = serde_json::from_value(obj.clone()).unwrap();
    api_for(client, obj)
        .create(&PostParams::default(), &o)
        .await
        .map(|_| ())
        .map_err(|e| e.to_string())
}

async fn delete(client: &Client, obj: &Value) {
    let name = obj["metadata"]["name"].as_str().unwrap().to_owned();
    let _ = api_for(client, obj)
        .delete(&name, &DeleteParams::default())
        .await;
}

async fn get(client: &Client, obj: &Value) -> Option<Value> {
    let name = obj["metadata"]["name"].as_str().unwrap();
    let o = api_for(client, obj).get_opt(name).await.ok()??;
    serde_json::to_value(o).ok()
}

fn condition<'a>(conditions: &'a Value, type_: &str) -> Option<&'a Value> {
    conditions.as_array()?.iter().find(|c| c["type"] == type_)
}

fn accepted(obj: &Value) -> Option<(String, String, String)> {
    let c = condition(&obj["status"]["conditions"], "Accepted")?;
    Some((
        c["status"].as_str()?.to_owned(),
        c["reason"].as_str()?.to_owned(),
        c["message"].as_str().unwrap_or_default().to_owned(),
    ))
}

async fn wait_accepted(client: &Client, obj: &Value, status: &str, reason: &str) -> String {
    let name = obj["metadata"]["name"].as_str().unwrap().to_owned();
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let current = get(client, obj).await;
        if let Some((s, r, m)) = current.as_ref().and_then(accepted)
            && s == status
            && r == reason
        {
            return m;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {name}: Accepted={status} {reason}; last seen: {:?}",
            current.map(|c| c["status"].clone())
        );
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

async fn listener_condition(client: &Client, listener: &str, type_: &str) -> Option<Value> {
    let gw = get(client, &gateway()).await?;
    let l = gw["status"]["listeners"]
        .as_array()?
        .iter()
        .find(|l| l["name"] == listener)?;
    condition(&l["conditions"], type_).cloned()
}

async fn metrics(addr: SocketAddr) -> String {
    let Ok(mut s) = tokio::net::TcpStream::connect(addr).await else {
        return String::new();
    };
    let req = format!("GET /metrics HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
    if s.write_all(req.as_bytes()).await.is_err() {
        return String::new();
    }
    let mut out = String::new();
    let _ = s.read_to_string(&mut out).await;
    out
}

fn gateway() -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {"namespace": APP, "name": "gw"},
        "spec": {
            "gatewayClassName": "fastwaf",
            "listeners": [
                {"name": "mqtt", "port": 1883, "protocol": "TCP"},
                {"name": "coap", "port": 5683, "protocol": "UDP"}
            ]
        }
    })
}

fn at(offset: chrono::Duration) -> String {
    (DateTime::<Utc>::from(std::time::SystemTime::now()) + offset)
        .to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn listener_override(name: &str, section: &str, mode: &str, expires: &str, reason: &str) -> Value {
    json!({
        "apiVersion": "fastwaf.franshub.io/v1alpha1",
        "kind": "FastWafListenerOverride",
        "metadata": {"namespace": APP, "name": name},
        "spec": {
            "targetRef": {"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "gw", "sectionName": section},
            "mode": mode,
            "expiresAt": expires,
            "reason": reason
        }
    })
}

fn listener_policy(name: &str, targets: Value, limits: Option<Value>, udp: Option<Value>) -> Value {
    let mut spec = json!({"targetRefs": targets});
    if let Some(l) = limits {
        spec["limits"] = l;
    }
    if let Some(u) = udp {
        spec["udp"] = u;
    }
    json!({
        "apiVersion": "fastwaf.franshub.io/v1alpha1",
        "kind": "FastWafListenerPolicy",
        "metadata": {"namespace": APP, "name": name},
        "spec": spec
    })
}

fn broker_policy(name: &str, target: &str, mqtt: Value) -> Value {
    json!({
        "apiVersion": "fastwaf.franshub.io/v1alpha1",
        "kind": "FastWafBrokerPolicy",
        "metadata": {"namespace": APP, "name": name},
        "spec": {
            "targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "TCPRoute", "name": target}],
            "mqtt": mqtt
        }
    })
}

fn section(s: &str) -> Value {
    json!([{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "gw", "sectionName": s}])
}

async fn events_with_reason(client: &Client, reason: &str) -> Vec<String> {
    let api: Api<k8s_openapi::api::events::v1::Event> = Api::namespaced(client.clone(), APP);
    api.list(&ListParams::default())
        .await
        .map(|l| {
            l.items
                .into_iter()
                .filter(|e| e.reason.as_deref() == Some(reason))
                .map(|e| e.note.unwrap_or_default())
                .collect()
        })
        .unwrap_or_default()
}

async fn rejected(client: &Client, what: &str, obj: Value, needle: &str) {
    match create(client, &obj).await {
        Ok(()) => panic!("{what}: accepted by the API server"),
        Err(e) => assert!(e.contains(needle), "{what}: {e}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn envtest_suite() {
    let (Some(bin), Some(gateway_api)) = (
        std::env::var_os("FASTWAF_ENVTEST_DIR"),
        std::env::var_os("FASTWAF_GATEWAY_API_CRDS"),
    ) else {
        eprintln!("FASTWAF_ENVTEST_DIR or FASTWAF_GATEWAY_API_CRDS not set; skipping");
        return;
    };
    fastwaf_snapshot::tls::ensure_crypto_provider();
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_env("FASTWAF_ENVTEST_LOG").unwrap_or_else(
                |_| tracing_subscriber::EnvFilter::new("fastwaf_gw_controller=debug"),
            ),
        )
        .with_test_writer()
        .try_init();
    let cluster = Cluster::start(Path::new(&bin)).await;
    let admin = cluster.admin.clone();
    let crds = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../deploy/crds");
    install_crds(
        &admin,
        &[
            PathBuf::from(gateway_api),
            crds.join("fastwaf-gateway-brokerpolicies.yaml"),
            crds.join("fastwaf-gateway-listenerpolicies.yaml"),
            crds.join("fastwaf-gateway-listeneroverrides.yaml"),
        ],
    )
    .await;
    for ns in [CONTROLLER_NS, APP] {
        apply(
            &admin,
            json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}}),
        )
        .await;
    }
    for obj in rbac::rbac_objects(CONTROLLER_NS, &[APP.to_owned()]) {
        apply(&admin, obj).await;
    }
    apply(
        &admin,
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "GatewayClass",
            "metadata": {"name": "fastwaf"},
            "spec": {"controllerName": fastwaf_gw_controller::CONTROLLER_NAME}
        }),
    )
    .await;
    apply(&admin, gateway()).await;
    apply(
        &admin,
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"namespace": APP, "name": "broker"},
            "spec": {"ports": [{"name": "mqtt", "port": 1883, "targetPort": 1883}], "selector": {"app": "broker"}}
        }),
    )
    .await;
    apply(
        &admin,
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1",
            "kind": "TCPRoute",
            "metadata": {"namespace": APP, "name": "mqtt"},
            "spec": {
                "parentRefs": [{"name": "gw", "sectionName": "mqtt"}],
                "rules": [{"backendRefs": [{"name": "broker", "port": 1883}]}]
            }
        }),
    )
    .await;

    let certs = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fastwaf-snapshot/tests/certs");
    let admin_addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let cfg = GatewayControllerConfig {
        namespace: CONTROLLER_NS.into(),
        gateway_namespaces: vec![APP.into()],
        class_name: "fastwaf".into(),
        dataplane: DataPlaneTemplate {
            image: "example.com/fastwaf:envtest".into(),
            replicas: 1,
            service_type: "ClusterIP".into(),
            ..DataPlaneTemplate::default()
        },
        snapshot_tls: TlsFiles::new(
            certs.join("controller.crt"),
            certs.join("controller.key"),
            certs.join("ca.crt"),
        ),
        admin: admin_addr,
    };
    let stop = CancellationToken::new();
    let ctl = tokio::spawn(fastwaf_gw_controller::run_with_client(
        cfg,
        cluster.controller.clone(),
        stop.clone(),
    ));

    eventually("Gateway accepted by the controller", || async {
        let gw = get(&admin, &gateway()).await?;
        (condition(&gw["status"]["conditions"], "Accepted")?["status"] == "True").then_some(())
    })
    .await;

    let soon = at(chrono::Duration::hours(1));
    rejected(
        &admin,
        "override without reason",
        listener_override("r1", "mqtt", "Observe", &soon, ""),
        "reason",
    )
    .await;
    rejected(
        &admin,
        "override with a blank reason",
        listener_override("r2", "mqtt", "Observe", &soon, "   "),
        "reason",
    )
    .await;
    rejected(
        &admin,
        "override with mode Enforce",
        listener_override("r3", "mqtt", "Enforce", &soon, "x"),
        "mode",
    )
    .await;
    rejected(
        &admin,
        "override with a bad time",
        listener_override("r4", "mqtt", "Observe", "tomorrow", "x"),
        "expiresAt",
    )
    .await;
    let mut no_section = listener_override("r5", "mqtt", "Observe", &soon, "x");
    no_section["spec"]["targetRef"]
        .as_object_mut()
        .unwrap()
        .remove("sectionName");
    rejected(
        &admin,
        "override without sectionName",
        no_section,
        "sectionName",
    )
    .await;

    rejected(
        &admin,
        "listener policy without limits",
        listener_policy("l1", section("mqtt"), None, None),
        "limits or udp is required",
    )
    .await;
    rejected(
        &admin,
        "listener policy per source above total",
        listener_policy(
            "l2",
            section("mqtt"),
            Some(json!({"maxConnections": 10, "maxConnectionsPerSource": 11})),
            None,
        ),
        "maxConnectionsPerSource must not exceed maxConnections",
    )
    .await;
    rejected(
        &admin,
        "listener policy with a bad CIDR",
        listener_policy(
            "l3",
            section("mqtt"),
            Some(json!({"denyCidrs": ["203.0.113.0/33"]})),
            None,
        ),
        "must be a CIDR",
    )
    .await;
    rejected(
        &admin,
        "listener policy with a short UDP idle timeout",
        listener_policy(
            "l4",
            section("coap"),
            None,
            Some(json!({"idleTimeoutMs": 999})),
        ),
        "idleTimeoutMs",
    )
    .await;
    rejected(
        &admin,
        "listener policy on a route",
        listener_policy(
            "l5",
            json!([{"group": "gateway.networking.k8s.io", "kind": "TCPRoute", "name": "mqtt"}]),
            Some(json!({"maxConnections": 1})),
            None,
        ),
        "kind",
    )
    .await;
    rejected(
        &admin,
        "listener policy with duplicate targets",
        listener_policy(
            "l6",
            json!([{"kind": "Gateway", "name": "gw"}, {"kind": "Gateway", "name": "gw"}]),
            Some(json!({"maxConnections": 1})),
            None,
        ),
        "unique",
    )
    .await;
    rejected(
        &admin,
        "listener policy with an empty limits object",
        listener_policy("l7", section("mqtt"), Some(json!({})), None),
        "limits",
    )
    .await;

    let rule = |topic: &str| json!({"rules": [{"name": "r", "action": "ALLOW", "operations": ["PUBLISH"], "topics": [topic]}]});
    rejected(
        &admin,
        "broker policy with '#' inside a filter",
        broker_policy("b1", "mqtt", rule("a/#/b")),
        "topics",
    )
    .await;
    rejected(
        &admin,
        "broker policy with a partial-level wildcard",
        broker_policy("b2", "mqtt", rule("a+/b")),
        "topics",
    )
    .await;
    rejected(
        &admin,
        "broker policy with a shared subscription prefix",
        broker_policy("b3", "mqtt", rule("$share/g/t")),
        "$share",
    )
    .await;
    rejected(
        &admin,
        "broker policy with %c inside a level",
        broker_policy("b4", "mqtt", rule("x%c")),
        "topics",
    )
    .await;
    rejected(
        &admin,
        "broker policy with a '*' inside a client id",
        broker_policy("b5", "mqtt", json!({"clients": {"denyIds": ["a*b"]}})),
        "denyIds",
    )
    .await;
    rejected(
        &admin,
        "broker policy with duplicate rule names",
        broker_policy(
            "b6",
            "mqtt",
            json!({"rules": [
                {"name": "r", "action": "ALLOW", "operations": ["PUBLISH"], "topics": ["a"]},
                {"name": "r", "action": "DENY", "operations": ["PUBLISH"], "topics": ["b"]}
            ]}),
        ),
        "Duplicate value",
    )
    .await;
    rejected(&admin, "broker policy with a zero burst", broker_policy("b7", "mqtt", json!({"rateLimits": [{"name": "a", "key": "CLIENT_ID", "requests": 1, "periodMs": 1000, "burst": 0}]})), "burst").await;
    rejected(&admin, "broker policy with a zero rate", broker_policy("b8", "mqtt", json!({"rateLimits": [{"name": "a", "key": "CLIENT_ID", "requests": 0, "periodMs": 1000}]})), "requests").await;
    rejected(
        &admin,
        "broker policy with QoS 3",
        broker_policy("b9", "mqtt", json!({"maxQos": 3})),
        "maxQos",
    )
    .await;
    let mut udp_target = broker_policy("b10", "mqtt", json!({}));
    udp_target["spec"]["targetRefs"][0]["kind"] = json!("UDPRoute");
    rejected(&admin, "broker policy on a UDPRoute", udp_target, "kind").await;
    let mut dup = broker_policy("b11", "mqtt", json!({}));
    dup["spec"]["targetRefs"] =
        json!([{"kind": "TCPRoute", "name": "mqtt"}, {"kind": "TCPRoute", "name": "mqtt"}]);
    rejected(
        &admin,
        "broker policy with duplicate targets",
        dup,
        "unique",
    )
    .await;

    let observe = listener_override("observe", "mqtt", "Observe", &soon, "broker migration");
    create(&admin, &observe).await.unwrap();
    let msg = wait_accepted(&admin, &observe, "True", "Accepted").await;
    assert!(msg.contains("Observe mode"), "{msg}");
    let c = eventually("listener Override=True", || {
        listener_condition(&admin, "mqtt", "fastwaf.franshub.io/Override")
    })
    .await;
    assert_eq!(c["status"], "True");
    assert_eq!(c["reason"], "OverrideActive");
    let notes = eventually("ListenerOverride event", || async {
        let n = events_with_reason(&admin, "ListenerOverride").await;
        (!n.is_empty()).then_some(n)
    })
    .await;
    assert!(
        notes.iter().any(|n| n.contains("broker migration")),
        "{notes:?}"
    );
    eventually("override metric", || async {
        metrics(admin_addr)
            .await
            .contains(
                r#"fastwaf_gw_override_active{gateway="app/gw",listener="mqtt",mode="OBSERVE"} 1"#,
            )
            .then_some(())
    })
    .await;
    assert!(
        metrics(admin_addr)
            .await
            .contains("fastwaf_gw_controller_leader 1")
    );

    let second = listener_override("second", "mqtt", "Passthrough", &soon, "also");
    create(&admin, &second).await.unwrap();
    let m = wait_accepted(&admin, &second, "False", "Conflicted").await;
    assert!(m.contains("app/observe"), "{m}");

    let far = listener_override(
        "far",
        "coap",
        "Passthrough",
        &at(chrono::Duration::days(8)),
        "too long",
    );
    create(&admin, &far).await.unwrap();
    let m = wait_accepted(&admin, &far, "False", "Invalid").await;
    assert!(m.contains("more than 7 days"), "{m}");

    let brief = listener_override(
        "brief",
        "coap",
        "Passthrough",
        &at(chrono::Duration::seconds(8)),
        "short test",
    );
    create(&admin, &brief).await.unwrap();
    wait_accepted(&admin, &brief, "True", "Accepted").await;
    let c = eventually("coap Override=True", || {
        listener_condition(&admin, "coap", "fastwaf.franshub.io/Override")
    })
    .await;
    assert_eq!(c["status"], "True");
    wait_accepted(&admin, &brief, "False", "Expired").await;
    eventually("coap Override condition removed", || async {
        listener_condition(&admin, "coap", "Accepted").await?;
        listener_condition(&admin, "coap", "fastwaf.franshub.io/Override")
            .await
            .is_none()
            .then_some(())
    })
    .await;
    eventually("OverrideExpired event", || async {
        (!events_with_reason(&admin, "OverrideExpired")
            .await
            .is_empty())
        .then_some(())
    })
    .await;

    let missing = listener_override("missing", "nope", "Observe", &soon, "x");
    create(&admin, &missing).await.unwrap();
    wait_accepted(&admin, &missing, "False", "TargetNotFound").await;

    delete(&admin, &second).await;
    delete(&admin, &observe).await;
    eventually("mqtt Override condition removed", || async {
        listener_condition(&admin, "mqtt", "Accepted").await?;
        listener_condition(&admin, "mqtt", "fastwaf.franshub.io/Override")
            .await
            .is_none()
            .then_some(())
    })
    .await;
    eventually("override metric removed", || async {
        let m = metrics(admin_addr).await;
        (m.contains("fastwaf_gw_controller_leader 1") && !m.contains(r#"listener="mqtt""#))
            .then_some(())
    })
    .await;

    let all = listener_policy(
        "all",
        json!([{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "gw"}]),
        Some(json!({"maxConnections": 5000, "denyCidrs": ["203.0.113.0/24"]})),
        Some(json!({"maxSessions": 100})),
    );
    create(&admin, &all).await.unwrap();
    let m = wait_accepted(&admin, &all, "True", "Accepted").await;
    assert!(m.contains("every listener of Gateway app/gw"), "{m}");
    let one = listener_policy(
        "one",
        section("mqtt"),
        Some(
            json!({"maxConnectionsPerSource": 50, "connectionRatePerSource": {"requests": 20, "periodMs": 1000}}),
        ),
        None,
    );
    create(&admin, &one).await.unwrap();
    wait_accepted(&admin, &one, "True", "Accepted").await;
    let too_many = listener_policy(
        "too-many",
        section("mqtt"),
        Some(json!({"maxConnectionsPerSource": 6000})),
        None,
    );
    create(&admin, &too_many).await.unwrap();
    wait_accepted(&admin, &too_many, "False", "Conflicted").await;
    let nowhere = listener_policy(
        "nowhere",
        section("nope"),
        Some(json!({"maxConnections": 1})),
        None,
    );
    create(&admin, &nowhere).await.unwrap();
    wait_accepted(&admin, &nowhere, "False", "TargetNotFound").await;
    delete(&admin, &one).await;
    let m = wait_accepted(&admin, &too_many, "False", "Invalid").await;
    assert!(m.contains("maxConnectionsPerSource"), "{m}");

    let bp = broker_policy(
        "telemetry",
        "mqtt",
        json!({"rules": [{"name": "t", "action": "ALLOW", "operations": ["PUBLISH", "SUBSCRIBE"], "topics": ["t/%c/#"]}], "rateLimits": [{"name": "per-client", "key": "CLIENT_ID", "requests": 10, "periodMs": 1000}]}),
    );
    create(&admin, &bp).await.unwrap();
    let m = wait_accepted(&admin, &bp, "True", "Accepted").await;
    assert!(m.contains("TCPRoute app/mqtt"), "{m}");
    let route = json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "TCPRoute", "metadata": {"namespace": APP, "name": "mqtt"}});
    eventually("route PolicyAttached=True", || async {
        let r = get(&admin, &route).await?;
        let parent = r["status"]["parents"].as_array()?.first()?.clone();
        let c = condition(&parent["conditions"], "fastwaf.franshub.io/PolicyAttached")?;
        (c["status"] == "True" && c["reason"] == "Attached").then_some(())
    })
    .await;
    let lost = broker_policy("lost", "nothing", json!({}));
    create(&admin, &lost).await.unwrap();
    wait_accepted(&admin, &lost, "False", "TargetNotFound").await;

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(20), ctl).await;
    drop(cluster);
}
