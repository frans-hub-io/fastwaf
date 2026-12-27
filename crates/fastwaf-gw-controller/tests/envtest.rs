//! envtest: the gateway controller against a local etcd and kube-apiserver, with exactly the
//! RBAC of `rbac::rbac_objects`. Covers the CRD validation of the FastWAF gateway kinds, listener
//! overrides (GW-15), listener policies and broker policy status, and the tenancy rules of
//! amendments A23-C to A28-C: per-Gateway proxy certificates, data-plane names held by another
//! Gateway, namespace admission, backends from managed EndpointSlices, platform maxima, missing
//! kinds, references that are missing or cannot be read, and listener certificates read by name
//! without list or watch.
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
use fastwaf_gw_controller::identity::IssuerFiles;
use fastwaf_gw_controller::plan::NsName;
use fastwaf_gw_controller::{DataPlaneTemplate, GatewayControllerConfig, provision, rbac};
use fastwaf_snapshot::TlsFiles;
use k8s_openapi::api::apps::v1::Deployment;
use k8s_openapi::api::core::v1::Namespace;
use k8s_openapi::api::core::v1::{ConfigMap, Secret};
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::{Api, ApiResource, DeleteParams, ListParams, Patch, PatchParams, PostParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use kube::core::{DynamicObject, GroupVersionKind};
use kube::{Client, Config};
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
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
        let sa_user = format!(
            "system:serviceaccount:{CONTROLLER_NS}:{}",
            rbac::SERVICE_ACCOUNT
        );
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
        "FastWafRoutePolicy" => "fastwafroutepolicies".to_owned(),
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
    admin_page(addr, "/metrics").await
}

async fn admin_page(addr: SocketAddr, path: &str) -> String {
    let Ok(mut s) = tokio::net::TcpStream::connect(addr).await else {
        return String::new();
    };
    let req = format!("GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n");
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
        "apiVersion": "fastwaf.franshub.io/v1beta1",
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
        "apiVersion": "fastwaf.franshub.io/v1beta1",
        "kind": "FastWafListenerPolicy",
        "metadata": {"namespace": APP, "name": name},
        "spec": spec
    })
}

fn broker_policy(name: &str, target: &str, mqtt: Value) -> Value {
    json!({
        "apiVersion": "fastwaf.franshub.io/v1beta1",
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

fn gateway_named(ns: &str, name: &str, listeners: Value) -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "Gateway",
        "metadata": {"namespace": ns, "name": name},
        "spec": {"gatewayClassName": "fastwaf", "listeners": listeners}
    })
}

async fn gateway_condition(
    client: &Client,
    gw: &Value,
    type_: &str,
) -> Option<(String, String, String)> {
    let g = get(client, gw).await?;
    let c = condition(&g["status"]["conditions"], type_)?;
    Some((
        c["status"].as_str()?.to_owned(),
        c["reason"].as_str()?.to_owned(),
        c["message"].as_str().unwrap_or_default().to_owned(),
    ))
}

async fn route_resolved(client: &Client, name: &str) -> Option<(String, String, String)> {
    let r = get(
        client,
        &json!({"apiVersion": "gateway.networking.k8s.io/v1", "kind": "TCPRoute", "metadata": {"namespace": APP, "name": name}}),
    )
    .await?;
    let parent = r["status"]["parents"].as_array()?.first()?.clone();
    let c = condition(&parent["conditions"], "ResolvedRefs")?;
    Some((
        c["status"].as_str()?.to_owned(),
        c["reason"].as_str()?.to_owned(),
        c["message"].as_str().unwrap_or_default().to_owned(),
    ))
}

fn tcp_route(name: &str, backend: &str) -> Value {
    json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "TCPRoute",
        "metadata": {"namespace": APP, "name": name},
        "spec": {
            "parentRefs": [{"name": "gw", "sectionName": "mqtt"}],
            "rules": [{"backendRefs": [{"name": backend, "port": 1883}]}]
        }
    })
}

/// The API server takes `spec.http` and `FastWafProxyConfig`, refuses mistakes in them, and the
/// controller may read the HTTP kinds and write their status with its own RBAC.
async fn http_checks(admin: &Client) {
    let policy = |http: Value| {
        let mut p = listener_policy("http", section("mqtt"), None, None);
        p["spec"]["http"] = http;
        p
    };
    let trusted = json!(["198.51.100.0/24"]);
    for (what, http, needle) in [
        (
            "a proxy list that trusts everyone",
            json!({"clientAddress": {"trustedProxies": ["0.0.0.0/0"]}}),
            "prefix longer than 0",
        ),
        (
            "a custom header without its name",
            json!({"clientAddress": {"trustedProxies": trusted, "header": "Custom"}}),
            "customHeader is required",
        ),
        (
            "a backend timeout above the request timeout",
            json!({"timeouts": {"request": "1ms", "backendRequest": "2ms"}}),
            "backendRequest must not exceed",
        ),
        (
            "an unknown relaxation",
            json!({"relaxations": ["BareLineFeed"]}),
            "Unsupported value",
        ),
    ] {
        rejected(admin, what, policy(http), needle).await;
    }
    let good = policy(json!({
        "timeouts": {"request": "5s"},
        "relaxations": ["FoldedHeaders"],
        "clientAddress": {"proxyProtocol": true, "trustedProxies": trusted, "header": "XForwardedFor", "trustedHops": 1}
    }));
    apply(admin, good.clone()).await;
    eventually("spec.http on a TCP listener is reported", || async {
        let p = get(admin, &good).await?;
        p["status"]["conditions"][0]["message"]
            .as_str()?
            .contains("spec.http has no effect")
            .then_some(())
    })
    .await;
    delete(admin, &good).await;

    let config = |spec: Value| {
        json!({
            "apiVersion": "fastwaf.franshub.io/v1beta1",
            "kind": "FastWafProxyConfig",
            "metadata": {"namespace": APP, "name": "proxies"},
            "spec": spec
        })
    };
    rejected(
        admin,
        "a quantity that is not one",
        config(json!({"resources": {"limits": {"cpu": "two"}}})),
        "resources.limits.cpu",
    )
    .await;
    apply(
        admin,
        config(json!({"replicas": 1, "resources": {"limits": {"cpu": 1, "memory": "512Mi"}}})),
    )
    .await;

    let route = json!({
        "apiVersion": "gateway.networking.k8s.io/v1",
        "kind": "HTTPRoute",
        "metadata": {"namespace": APP, "name": "web"},
        "spec": {"parentRefs": [{"name": "gw"}], "rules": [{"backendRefs": [{"name": "web", "port": 80}]}]}
    });
    apply(admin, route.clone()).await;
    eventually("status of an HTTPRoute no listener takes", || async {
        let r = get(admin, &route).await?;
        (r["status"]["parents"][0]["conditions"][0]["reason"] == "NotAllowedByListeners")
            .then_some(())
    })
    .await;
    delete(admin, &route).await;
}

async fn tenancy_checks(admin: &Client, controller: &Client, certs: &Path) {
    let gw = get(admin, &gateway()).await.unwrap();
    let uid = gw["metadata"]["uid"].as_str().unwrap().to_owned();
    let name = provision::object_name(&NsName::new(APP, "gw"));
    assert_eq!(name.len(), 63);
    let deployments: Api<Deployment> = Api::namespaced(admin.clone(), CONTROLLER_NS);
    let deployment = eventually("proxy Deployment", || async {
        deployments.get_opt(&name).await.ok().flatten()
    })
    .await;
    let env = &deployment
        .spec
        .as_ref()
        .unwrap()
        .template
        .spec
        .as_ref()
        .unwrap()
        .containers[0]
        .env
        .clone()
        .unwrap();
    let env_of = |k: &str| {
        env.iter()
            .find(|e| e.name == k)
            .and_then(|e| e.value.clone())
            .unwrap_or_default()
    };
    assert_eq!(env_of("FASTWAF_GATEWAY_NAMESPACE"), APP);
    assert_eq!(env_of("FASTWAF_GATEWAY_NAME"), "gw");
    assert_eq!(env_of("FASTWAF_GATEWAY_UID"), uid);
    let secrets: Api<Secret> = Api::namespaced(admin.clone(), CONTROLLER_NS);
    let secret = eventually("per-Gateway proxy certificate Secret", || async {
        secrets.get_opt(&format!("{name}-tls")).await.ok().flatten()
    })
    .await;
    let owner = &secret.metadata.owner_references.as_ref().unwrap()[0];
    assert_eq!(owner.kind, "Deployment");
    assert_eq!(Some(&owner.uid), deployment.metadata.uid.as_ref());
    let data = secret.data.as_ref().unwrap();
    let crt = &data["tls.crt"].0;
    let leaf = CertificateDer::pem_slice_iter(crt).next().unwrap().unwrap();
    assert_eq!(
        fastwaf_snapshot::tls::dns_sans(&leaf),
        vec![format!(
            "{uid}.gateway.fastwaf-gateway-proxy.{CONTROLLER_NS}.svc"
        )]
    );
    assert!(data.contains_key("tls.key") && data.contains_key("ca.crt"));

    let tenant_secrets: Api<Secret> = Api::namespaced(controller.clone(), APP);
    assert!(
        tenant_secrets.list(&ListParams::default()).await.is_err(),
        "the controller cannot list tenant Secrets"
    );
    let tenant_cms: Api<ConfigMap> = Api::namespaced(controller.clone(), APP);
    assert!(
        tenant_cms.list(&ListParams::default()).await.is_err(),
        "the controller cannot list ConfigMaps in tenant namespaces"
    );

    let outside = gateway_named(
        "plain",
        "outside",
        json!([{"name": "mqtt", "port": 1883, "protocol": "TCP"}]),
    );
    apply(admin, outside.clone()).await;
    let (status, reason, message) =
        eventually("Gateway in an unlabelled namespace refused", || async {
            gateway_condition(admin, &outside, "Accepted")
                .await
                .filter(|c| c.0 == "False")
        })
        .await;
    assert_eq!(
        (status.as_str(), reason.as_str()),
        ("False", "NamespaceNotAllowed")
    );
    assert!(
        message.contains("fastwaf.franshub.io/gateway-class=fastwaf"),
        "{message}"
    );
    delete(admin, &outside).await;

    let gw2 = NsName::new(APP, "gw2");
    let taken = provision::object_name(&gw2);
    apply(
        admin,
        json!({
            "apiVersion": "apps/v1",
            "kind": "Deployment",
            "metadata": {"namespace": CONTROLLER_NS, "name": taken, "annotations": {"fastwaf.franshub.io/gateway": "other/x"}},
            "spec": {
                "selector": {"matchLabels": {"app": "x"}},
                "template": {"metadata": {"labels": {"app": "x"}}, "spec": {"containers": [{"name": "x", "image": "example.com/x:1"}]}}
            }
        }),
    )
    .await;
    let second = gateway_named(
        APP,
        "gw2",
        json!([{"name": "mqtt", "port": 1883, "protocol": "TCP"}]),
    );
    apply(admin, second.clone()).await;
    let (_, reason, message) = eventually("Gateway whose data-plane name is taken", || async {
        gateway_condition(admin, &second, "Programmed")
            .await
            .filter(|c| c.1 == "NameInUse")
    })
    .await;
    assert_eq!(reason, "NameInUse");
    assert!(message.contains("belongs to Gateway other/x"), "{message}");
    let kept = deployments.get(&taken).await.unwrap();
    assert_eq!(
        kept.metadata.annotations.unwrap()["fastwaf.franshub.io/gateway"],
        "other/x",
        "the object of another Gateway is not adopted"
    );
    assert!(
        secrets
            .get_opt(&format!("{taken}-tls"))
            .await
            .unwrap()
            .is_none(),
        "no certificate is issued for a Gateway whose name is taken"
    );
    delete(admin, &second).await;

    apply(
        admin,
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"namespace": APP, "name": "bare"},
            "spec": {"ports": [{"name": "mqtt", "port": 1883, "targetPort": 1883}]}
        }),
    )
    .await;
    apply(
        admin,
        json!({
            "apiVersion": "v1",
            "kind": "Service",
            "metadata": {"namespace": APP, "name": "sel"},
            "spec": {"ports": [{"name": "mqtt", "port": 1883, "targetPort": 1883}], "selector": {"app": "sel"}}
        }),
    )
    .await;
    apply(
        admin,
        json!({
            "apiVersion": "discovery.k8s.io/v1",
            "kind": "EndpointSlice",
            "metadata": {"namespace": APP, "name": "sel-manual", "labels": {"kubernetes.io/service-name": "sel"}},
            "addressType": "IPv4",
            "endpoints": [{"addresses": ["198.51.100.7"]}],
            "ports": [{"name": "mqtt", "port": 1883, "protocol": "TCP"}]
        }),
    )
    .await;
    apply(admin, tcp_route("bare", "bare")).await;
    apply(admin, tcp_route("sel", "sel")).await;
    let (_, reason, message) = eventually("Service without a selector refused", || async {
        route_resolved(admin, "bare")
            .await
            .filter(|c| c.0 == "False")
    })
    .await;
    assert_eq!(reason, "UnsupportedValue");
    assert!(message.contains("no selector"), "{message}");
    let (_, reason, message) = eventually(
        "Service with an unmanaged EndpointSlice refused",
        || async {
            route_resolved(admin, "sel")
                .await
                .filter(|c| c.0 == "False")
        },
    )
    .await;
    assert_eq!(reason, "UnsupportedValue");
    assert!(message.contains("does not manage"), "{message}");
    for r in ["bare", "sel"] {
        delete(admin, &tcp_route(r, r)).await;
    }

    let secret_api: Api<Secret> = Api::namespaced(admin.clone(), APP);
    let pem = |f: &str| std::fs::read(certs.join(f)).unwrap();
    secret_api
        .create(
            &PostParams::default(),
            &Secret {
                metadata: kube::core::ObjectMeta {
                    name: Some("cert".into()),
                    namespace: Some(APP.into()),
                    ..Default::default()
                },
                type_: Some("kubernetes.io/tls".into()),
                data: Some(std::collections::BTreeMap::from([
                    (
                        "tls.crt".to_owned(),
                        k8s_openapi::ByteString(pem("server.crt")),
                    ),
                    (
                        "tls.key".to_owned(),
                        k8s_openapi::ByteString(pem("server.key")),
                    ),
                ])),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let tls_gw = gateway_named(
        APP,
        "tlsgw",
        json!([
            {"name": "good", "port": 8883, "protocol": "TLS", "hostname": "a.example.com", "tls": {"certificateRefs": [{"name": "cert"}]}},
            {"name": "missing", "port": 8883, "protocol": "TLS", "hostname": "b.example.com", "tls": {"certificateRefs": [{"name": "nope"}]}}
        ]),
    );
    apply(admin, tls_gw.clone()).await;
    let listener_rr = |l: &'static str| {
        let tls_gw = tls_gw.clone();
        async move {
            let g = get(admin, &tls_gw).await?;
            let ls = g["status"]["listeners"].as_array()?;
            let me = ls.iter().find(|x| x["name"] == l)?;
            let c = condition(&me["conditions"], "ResolvedRefs")?;
            Some((
                c["status"].as_str()?.to_owned(),
                c["reason"].as_str()?.to_owned(),
            ))
        }
    };
    let good = eventually("certificate Secret read by name", || async {
        listener_rr("good").await.filter(|c| c.0 == "True")
    })
    .await;
    assert_eq!(good.1, "ResolvedRefs");
    let missing = eventually("missing certificate Secret reported", || async {
        listener_rr("missing").await.filter(|c| c.0 == "False")
    })
    .await;
    assert_eq!(missing.1, "InvalidCertificateRef");
    let mut mtls_gw = tls_gw.clone();
    mtls_gw["spec"]["tls"] = json!({"frontend": {"default": {"validation": {
        "caCertificateRefs": [{"group": "", "kind": "ConfigMap", "name": "devices"}]
    }}}});
    apply(admin, mtls_gw).await;
    let no_ca = eventually("missing client CA ConfigMap reported", || async {
        listener_rr("good").await.filter(|c| c.0 == "False")
    })
    .await;
    assert_eq!(no_ca.1, "InvalidCACertificateRef");
    let config_maps: Api<ConfigMap> = Api::namespaced(admin.clone(), APP);
    config_maps
        .create(
            &PostParams::default(),
            &ConfigMap {
                metadata: kube::core::ObjectMeta {
                    name: Some("devices".into()),
                    namespace: Some(APP.into()),
                    ..Default::default()
                },
                data: Some(std::collections::BTreeMap::from([(
                    "ca.crt".to_owned(),
                    String::from_utf8(pem("ca.crt")).unwrap(),
                )])),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let with_ca = eventually("client CA ConfigMap read by name", || async {
        listener_rr("good").await.filter(|c| c.0 == "True")
    })
    .await;
    assert_eq!(with_ca.1, "ResolvedRefs");
    delete(admin, &tls_gw).await;
    delete(
        admin,
        &json!({"apiVersion": "v1", "kind": "ConfigMap", "metadata": {"namespace": APP, "name": "devices"}}),
    )
    .await;
}

/// The Gateway's Deployment and Service.
async fn data_plane(client: &Client, gw: &Value) -> [Option<Value>; 2] {
    let key = NsName::new(APP, gw["metadata"]["name"].as_str().unwrap());
    let name = provision::object_name(&key);
    let object = |api_version: &str, kind: &str| json!({"apiVersion": api_version, "kind": kind, "metadata": {"namespace": CONTROLLER_NS, "name": name}});
    [
        get(client, &object("apps/v1", "Deployment")).await,
        get(client, &object("v1", "Service")).await,
    ]
}

/// A Gateway keeps its Deployment and Service while its certificate is missing or cannot be
/// read, and a new one gets none before its references are read.
async fn reference_checks(admin: &Client) {
    let cert = json!({"apiVersion": "v1", "kind": "Secret", "metadata": {"namespace": APP, "name": "cert"}});
    let mut saved = get(admin, &cert).await.unwrap();
    saved["apiVersion"] = json!("v1");
    saved["kind"] = json!("Secret");
    saved["metadata"] = cert["metadata"].clone();
    let tls = |name: &str, secret: &str| {
        gateway_named(
            APP,
            name,
            json!([{"name": "tls", "port": 8883, "protocol": "TLS", "tls": {"certificateRefs": [{"name": secret}]}}]),
        )
    };
    let gw = tls("stays", "cert");
    apply(admin, gw.clone()).await;
    let uids = |objects: [Option<Value>; 2]| {
        let [d, s] = objects;
        Some((
            d?["metadata"]["uid"].clone(),
            s.as_ref()?["metadata"]["uid"].clone(),
            s?["spec"]["clusterIP"].clone(),
        ))
    };
    let before = eventually("data plane of a TLS Gateway", || async {
        uids(data_plane(admin, &gw).await)
    })
    .await;
    eventually("waiting for proxies", || async {
        gateway_condition(admin, &gw, "Programmed")
            .await
            .filter(|c| c.2.contains("Ready data-plane pod"))
    })
    .await;
    delete(admin, &cert).await;
    eventually("missing certificate reported", || async {
        gateway_condition(admin, &gw, "Programmed")
            .await
            .filter(|c| c.0 == "False" && c.2.contains("no listener can be programmed"))
    })
    .await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(uids(data_plane(admin, &gw).await), Some(before.clone()));

    let binding = rbac::rbac_objects(CONTROLLER_NS, &[APP.to_owned()])
        .into_iter()
        .find(|o| o["kind"] == "RoleBinding" && o["metadata"]["namespace"] == APP)
        .unwrap();
    let mut second = saved.clone();
    second["metadata"]["name"] = json!("second");
    apply(admin, saved).await;
    apply(admin, second).await;
    eventually("certificate used again", || async {
        gateway_condition(admin, &gw, "Programmed")
            .await
            .filter(|c| c.2.contains("Ready data-plane pod"))
    })
    .await;
    delete(admin, &binding).await;
    tokio::time::sleep(Duration::from_secs(2)).await;
    let new = tls("waits", "second");
    apply(admin, new.clone()).await;
    let (status, reason, message) = eventually("failed read reported", || async {
        gateway_condition(admin, &new, "Programmed")
            .await
            .filter(|c| c.2.contains("403"))
    })
    .await;
    assert_eq!((status.as_str(), reason.as_str()), ("False", "Pending"));
    assert!(message.contains("app/second"), "{message}");
    assert_eq!(data_plane(admin, &new).await, [None, None]);
    assert_eq!(uids(data_plane(admin, &gw).await), Some(before));
    apply(admin, binding).await;
    eventually("data plane once the read works", || async {
        uids(data_plane(admin, &new).await)
    })
    .await;
    delete(admin, &gw).await;
    delete(admin, &new).await;
    eventually("data plane of a deleted Gateway removed", || async {
        (data_plane(admin, &gw).await == [None, None]).then_some(())
    })
    .await;
}

/// The suite runs the gateway controller without the WAF controller, so it elects its own leader
/// and needs a Lease and an epoch ConfigMap that the shipped RBAC does not grant.
fn own_election_rbac() -> [Value; 2] {
    let name = "envtest-gateway-election";
    let metadata = json!({"name": name, "namespace": CONTROLLER_NS});
    [
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "Role",
            "metadata": metadata,
            "rules": [
                {"apiGroups": ["coordination.k8s.io"], "resources": ["leases"], "verbs": ["create", "get", "update", "patch"]},
                {"apiGroups": [""], "resources": ["configmaps"], "verbs": ["create", "get", "update", "patch"]},
            ],
        }),
        json!({
            "apiVersion": "rbac.authorization.k8s.io/v1",
            "kind": "RoleBinding",
            "metadata": metadata,
            "roleRef": {"apiGroup": "rbac.authorization.k8s.io", "kind": "Role", "name": name},
            "subjects": [{"kind": "ServiceAccount", "name": rbac::SERVICE_ACCOUNT, "namespace": CONTROLLER_NS}],
        }),
    ]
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
    let broker_policies = [crds.join("fastwaf-gateway-brokerpolicies.yaml")];
    install_crds(
        &admin,
        &[
            PathBuf::from(gateway_api),
            crds.join("fastwaf-gateway-listenerpolicies.yaml"),
            crds.join("fastwaf-gateway-listeneroverrides.yaml"),
            crds.join("fastwaf-gateway-proxyconfigs.yaml"),
            crds.join("fastwaf-gateway-routepolicies.yaml"),
        ],
    )
    .await;
    for ns in [CONTROLLER_NS, APP, "plain"] {
        let mut obj = json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": ns}});
        if ns == APP {
            obj["metadata"]["labels"] = json!({"fastwaf.franshub.io/gateway-class": "fastwaf"});
        }
        apply(&admin, obj).await;
    }
    for obj in rbac::rbac_objects(CONTROLLER_NS, &[APP.to_owned()])
        .into_iter()
        .chain(own_election_rbac())
    {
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
    openssl(
        &[
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            "gwca.key",
        ],
        &cluster.dir,
    );
    openssl(
        &[
            "req",
            "-x509",
            "-new",
            "-key",
            "gwca.key",
            "-subj",
            "/CN=envtest gateway CA",
            "-days",
            "2",
            "-out",
            "gwca.crt",
            "-addext",
            "basicConstraints=critical,CA:TRUE",
            "-addext",
            "keyUsage=critical,keyCertSign,cRLSign",
        ],
        &cluster.dir,
    );
    let admin_addr: SocketAddr = format!("127.0.0.1:{}", free_port()).parse().unwrap();
    let cfg = GatewayControllerConfig {
        namespace: CONTROLLER_NS.into(),
        gateway_namespaces: vec![APP.into()],
        class_name: "fastwaf".into(),
        dataplane: DataPlaneTemplate {
            image: "example.com/fastwaf:envtest".into(),
            replicas: 1,
            service_type: "ClusterIP".into(),
            issuer: IssuerFiles {
                cert: cluster.dir.join("gwca.crt"),
                key: cluster.dir.join("gwca.key"),
                validity_days: 30,
                renew_before_days: 5,
            },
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

    let not_ready = |what: &'static str| async move {
        eventually(what, || async {
            let page = admin_page(admin_addr, "/readyz").await;
            (page.starts_with("HTTP/1.1 503") && page.contains("FastWafBrokerPolicy")).then_some(())
        })
        .await;
    };
    not_ready("not Ready without a policy kind").await;
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert!(
        gateway_condition(&admin, &gateway(), "Accepted")
            .await
            .is_none_or(|c| c.0 != "True"),
        "nothing is planned while a kind is missing"
    );
    install_crds(&admin, &broker_policies).await;
    eventually("Ready once the kind is installed", || async {
        admin_page(admin_addr, "/readyz")
            .await
            .starts_with("HTTP/1.1 200")
            .then_some(())
    })
    .await;

    eventually("Gateway accepted by the controller", || async {
        let gw = get(&admin, &gateway()).await?;
        (condition(&gw["status"]["conditions"], "Accepted")?["status"] == "True").then_some(())
    })
    .await;

    tenancy_checks(&admin, &cluster.controller, &certs).await;
    reference_checks(&admin).await;
    http_checks(&admin).await;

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
        "limits, udp or http is required",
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
            Some(json!({"denyCIDRs": ["203.0.113.0/33"]})),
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
            Some(json!({"idleTimeout": "999ms"})),
        ),
        "idleTimeout",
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

    let rule = |topic: &str| json!({"rules": [{"name": "r", "action": "Allow", "operations": ["Publish"], "topics": [topic]}]});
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
                {"name": "r", "action": "Allow", "operations": ["Publish"], "topics": ["a"]},
                {"name": "r", "action": "Deny", "operations": ["Publish"], "topics": ["b"]}
            ]}),
        ),
        "Duplicate value",
    )
    .await;
    rejected(&admin, "broker policy with a zero burst", broker_policy("b7", "mqtt", json!({"rateLimits": [{"name": "a", "key": "ClientID", "requests": 1, "period": "1s", "burst": 0}]})), "burst").await;
    rejected(&admin, "broker policy with a zero rate", broker_policy("b8", "mqtt", json!({"rateLimits": [{"name": "a", "key": "ClientID", "requests": 0, "period": "1s"}]})), "requests").await;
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
        Some(json!({"maxConnections": 5000, "denyCIDRs": ["203.0.113.0/24"]})),
        Some(json!({"maxSessions": 100})),
    );
    create(&admin, &all).await.unwrap();
    let m = wait_accepted(&admin, &all, "True", "Accepted").await;
    assert!(m.contains("every listener of Gateway app/gw"), "{m}");
    let one = listener_policy(
        "one",
        section("mqtt"),
        Some(
            json!({"maxConnectionsPerSource": 50, "connectionRatePerSource": {"requests": 20, "period": "1s"}}),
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

    let loud = listener_policy(
        "loud",
        section("coap"),
        None,
        Some(json!({"replyRatio": 50})),
    );
    create(&admin, &loud).await.unwrap();
    let m = wait_accepted(&admin, &loud, "False", "Invalid").await;
    assert!(m.contains("above the platform maximum 3"), "{m}");
    delete(&admin, &loud).await;

    let bp = broker_policy(
        "telemetry",
        "mqtt",
        json!({"rules": [{"name": "t", "action": "Allow", "operations": ["Publish", "Subscribe"], "topics": ["t/%c/#"]}], "rateLimits": [{"name": "per-client", "key": "ClientID", "requests": 10, "period": "1s"}]}),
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

    let status = get(&admin, &route).await.unwrap()["status"].clone();
    let crd = json!({"apiVersion": "apiextensions.k8s.io/v1", "kind": "CustomResourceDefinition", "metadata": {"name": "fastwafbrokerpolicies.fastwaf.franshub.io"}});
    delete(&admin, &crd).await;
    not_ready("not Ready after a policy kind is removed").await;
    tokio::time::sleep(Duration::from_secs(5)).await;
    assert_eq!(
        get(&admin, &route).await.unwrap()["status"],
        status,
        "the policy is not taken for deleted"
    );
    install_crds(&admin, &broker_policies).await;
    eventually("Ready again", || async {
        admin_page(admin_addr, "/readyz")
            .await
            .starts_with("HTTP/1.1 200")
            .then_some(())
    })
    .await;

    stop.cancel();
    let _ = tokio::time::timeout(Duration::from_secs(20), ctl).await;
    drop(cluster);
}
