//! envtest harness: a local etcd + kube-apiserver (random ports, token auth, RBAC), CRD
//! installation, in-process snapshot sinks posing as data-plane pods, and helpers.

#![allow(dead_code)]

pub mod licensing;

use std::net::{IpAddr, SocketAddr, TcpListener as StdListener};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use fastwaf_controller::config::{
    ControllerConfig, LeaderElectionSettings, PackSource, PodIdentity, ReconcileSettings,
    RouteAttachment, SnapshotTls,
};
use fastwaf_controller::{
    CommunityEntitlements, ControllerOptions, ControllerPlugins, Entitlements, FastWafPolicy,
    LicenseStateStore,
};
use fastwaf_snapshot::{
    SinkConfig, SinkServer, SinkServerConfig, SnapshotSinkService, TlsFiles, serve_sink,
};
use k8s_openapi::api::core::v1::{Namespace, Pod};
use k8s_openapi::apiextensions_apiserver::pkg::apis::apiextensions::v1::CustomResourceDefinition;
use kube::api::{Api, ApiResource, DeleteParams, ListParams, Patch, PatchParams, PostParams};
use kube::config::{KubeConfigOptions, Kubeconfig};
use kube::core::DynamicObject;
use kube::{Client, Config};
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;
use tokio_util::sync::CancellationToken;

pub const CONTROLLER_NS: &str = "fastwaf-system";
/// User (and RBAC object name) of the controller that runs with `watchNamespaces`.
pub const SCOPED_USER: &str = "fastwaf-controller-scoped";
pub const WAIT: Duration = Duration::from_secs(60);

pub fn certs() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../fastwaf-snapshot/tests/certs")
}

fn free_port() -> u16 {
    StdListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

/// A running etcd + kube-apiserver; both are stopped by PID on drop.
pub struct Cluster {
    etcd: Child,
    apiserver: Child,
    pub dir: PathBuf,
    pub client: Client,
    /// Client of the `fastwaf-controller` user (RBAC from `fastwaf_controller::rbac` only).
    pub controller_client: Client,
    /// Client of the `fastwaf-controller-scoped` user (the namespaced RBAC of
    /// [`scoped_rbac_objects`] only).
    pub scoped_client: Client,
}

impl Drop for Cluster {
    fn drop(&mut self) {
        for c in [&mut self.apiserver, &mut self.etcd] {
            let _ = c.kill();
            let _ = c.wait();
        }
    }
}

/// Stack of the thread that parses CRD files: third-party CRDs nest their OpenAPI schemas
/// deeply, and the recursive YAML parser in a debug build needs more than the 2 MiB of a test
/// thread for them.
const CRD_PARSE_STACK: usize = 64 * 1024 * 1024;

/// Parses a multi-document CRD file on a thread with [`CRD_PARSE_STACK`].
fn parse_crd_documents(f: &Path, text: String) -> Vec<Value> {
    let shown = f.display().to_string();
    std::thread::Builder::new()
        .name("crd-parse".into())
        .stack_size(CRD_PARSE_STACK)
        .spawn(move || {
            let docs: Vec<Value> =
                serde_saphyr::from_str_multiple(&text).unwrap_or_else(|e| panic!("{shown}: {e}"));
            docs
        })
        .expect("spawn the CRD parser thread")
        .join()
        .expect("CRD parser thread")
}

impl Cluster {
    pub async fn start(envtest: &Path) -> Cluster {
        let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("envtest-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("etcd")).unwrap();
        std::fs::create_dir_all(dir.join("certs")).unwrap();
        let ok = Command::new("openssl")
            .args(["genrsa", "-out"])
            .arg(dir.join("sa.key"))
            .arg("2048")
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "openssl genrsa");
        let ok = Command::new("openssl")
            .args(["rsa", "-pubout", "-in"])
            .arg(dir.join("sa.key"))
            .arg("-out")
            .arg(dir.join("sa.pub"))
            .stderr(Stdio::null())
            .status()
            .unwrap()
            .success();
        assert!(ok, "openssl rsa");
        let mut tok = [0u8; 16];
        getrandom::fill(&mut tok).unwrap();
        let token = hex::encode(tok);
        getrandom::fill(&mut tok).unwrap();
        let ctl_token = hex::encode(tok);
        getrandom::fill(&mut tok).unwrap();
        let scoped_token = hex::encode(tok);
        std::fs::write(
            dir.join("tokens.csv"),
            format!("{token},envtest-admin,envtest-admin,system:masters\n{ctl_token},fastwaf-controller,fastwaf-controller\n{scoped_token},{SCOPED_USER},{SCOPED_USER}\n"),
        )
        .unwrap();
        let (client_port, peer_port, secure_port) = (free_port(), free_port(), free_port());
        let etcd_log = std::fs::File::create(dir.join("etcd.log")).unwrap();
        let etcd = Command::new(envtest.join("etcd"))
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
            .stderr(etcd_log)
            .spawn()
            .unwrap();
        let api_log = std::fs::File::create(dir.join("apiserver.log")).unwrap();
        let apiserver = Command::new(envtest.join("kube-apiserver"))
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
            .stderr(api_log)
            .spawn()
            .unwrap();
        let crt = dir.join("certs/apiserver.crt");
        for _ in 0..240 {
            if crt.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let client_for = |token: &str| {
            let kubeconfig = format!(
                "apiVersion: v1\nkind: Config\nclusters:\n  - name: envtest\n    cluster:\n      server: https://127.0.0.1:{secure_port}\n      certificate-authority: {}\nusers:\n  - name: u\n    user:\n      token: {token}\ncontexts:\n  - name: envtest\n    context: {{cluster: envtest, user: u}}\ncurrent-context: envtest\n",
                crt.display()
            );
            serde_saphyr::from_str::<Kubeconfig>(&kubeconfig).unwrap()
        };
        let config =
            Config::from_custom_kubeconfig(client_for(&token), &KubeConfigOptions::default())
                .await
                .unwrap();
        let client = Client::try_from(config).unwrap();
        let config =
            Config::from_custom_kubeconfig(client_for(&ctl_token), &KubeConfigOptions::default())
                .await
                .unwrap();
        let controller_client = Client::try_from(config).unwrap();
        let config = Config::from_custom_kubeconfig(
            client_for(&scoped_token),
            &KubeConfigOptions::default(),
        )
        .await
        .unwrap();
        let scoped_client = Client::try_from(config).unwrap();
        let mut cluster = Cluster {
            etcd,
            apiserver,
            dir,
            client,
            controller_client,
            scoped_client,
        };
        for i in 0..240 {
            if cluster.client.list_api_groups().await.is_ok() {
                let ns: Api<Namespace> = Api::all(cluster.client.clone());
                if ns.list(&ListParams::default().limit(1)).await.is_ok() {
                    return cluster;
                }
            }
            if i == 239 {
                let log =
                    std::fs::read_to_string(cluster.dir.join("apiserver.log")).unwrap_or_default();
                let tail: String = log.lines().rev().take(20).collect::<Vec<_>>().join("\n");
                let _ = cluster.apiserver.kill();
                panic!("apiserver did not become ready:\n{tail}");
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        unreachable!()
    }

    /// Installs every CustomResourceDefinition from the files (server-side apply, later files
    /// win) and waits until they are established.
    pub async fn install_crds(&self, files: &[PathBuf]) {
        let api: Api<CustomResourceDefinition> = Api::all(self.client.clone());
        let mut names = Vec::new();
        for f in files {
            let text =
                std::fs::read_to_string(f).unwrap_or_else(|e| panic!("{}: {e}", f.display()));
            let docs = parse_crd_documents(f, text);
            for d in docs {
                if d.get("kind").and_then(Value::as_str) != Some("CustomResourceDefinition") {
                    continue;
                }
                let name = d["metadata"]["name"].as_str().unwrap().to_owned();
                let mut d = d;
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

    pub async fn namespace(&self, name: &str) {
        let api: Api<Namespace> = Api::all(self.client.clone());
        let ns: Namespace = serde_json::from_value(json!({"metadata": {"name": name}})).unwrap();
        let _ = api.create(&PostParams::default(), &ns).await;
    }
}

/// Polls `f` every 200 ms until it returns `Some`.
pub async fn eventually<T, F, Fut>(what: &str, mut f: F) -> T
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
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

pub fn resource(api_version: &str, kind: &str) -> ApiResource {
    let (group, version) = api_version.split_once('/').unwrap_or(("", api_version));
    let plural = match kind {
        "GatewayClass" => "gatewayclasses".to_owned(),
        "ReferenceGrant" => "referencegrants".to_owned(),
        "EnvoyExtensionPolicy" => "envoyextensionpolicies".to_owned(),
        "ClientTrafficPolicy" => "clienttrafficpolicies".to_owned(),
        "BackendTrafficPolicy" => "backendtrafficpolicies".to_owned(),
        "TrafficPolicy" => "trafficpolicies".to_owned(),
        "ListenerPolicy" => "listenerpolicies".to_owned(),
        "BackendConfigPolicy" => "backendconfigpolicies".to_owned(),
        "DestinationRule" => "destinationrules".to_owned(),
        "FastWafPolicy" => "fastwafpolicies".to_owned(),
        k => format!("{}s", k.to_ascii_lowercase()),
    };
    ApiResource {
        group: group.to_owned(),
        version: version.to_owned(),
        api_version: api_version.to_owned(),
        kind: kind.to_owned(),
        plural,
    }
}

fn dyn_api(client: &Client, api_version: &str, kind: &str, ns: Option<&str>) -> Api<DynamicObject> {
    let ar = resource(api_version, kind);
    match ns {
        Some(ns) => Api::namespaced_with(client.clone(), ns, &ar),
        None => Api::all_with(client.clone(), &ar),
    }
}

/// Server-side applies an object given as JSON (`apiVersion`, `kind`, `metadata`).
pub async fn apply(client: &Client, v: Value) {
    let av = v["apiVersion"].as_str().unwrap().to_owned();
    let kind = v["kind"].as_str().unwrap().to_owned();
    let ns = v["metadata"]["namespace"].as_str().map(str::to_owned);
    let name = v["metadata"]["name"].as_str().unwrap().to_owned();
    dyn_api(client, &av, &kind, ns.as_deref())
        .patch(
            &name,
            &PatchParams::apply("fastwaf-envtest").force(),
            &Patch::Apply(&v),
        )
        .await
        .unwrap_or_else(|e| panic!("apply {kind} {name}: {e}"));
}

pub async fn get(
    client: &Client,
    api_version: &str,
    kind: &str,
    ns: &str,
    name: &str,
) -> Option<DynamicObject> {
    dyn_api(client, api_version, kind, (!ns.is_empty()).then_some(ns))
        .get_opt(name)
        .await
        .ok()
        .flatten()
}

pub async fn delete(client: &Client, api_version: &str, kind: &str, ns: &str, name: &str) {
    let _ = dyn_api(client, api_version, kind, (!ns.is_empty()).then_some(ns))
        .delete(name, &DeleteParams::default())
        .await;
}

pub async fn list_names(client: &Client, api_version: &str, kind: &str) -> Vec<String> {
    dyn_api(client, api_version, kind, None)
        .list(&ListParams::default())
        .await
        .map(|l| {
            l.items
                .iter()
                .map(|o| {
                    format!(
                        "{}/{}",
                        o.metadata.namespace.clone().unwrap_or_default(),
                        o.metadata.name.clone().unwrap_or_default()
                    )
                })
                .collect()
        })
        .unwrap_or_default()
}

pub async fn policy(client: &Client, ns: &str, name: &str) -> Option<FastWafPolicy> {
    Api::<FastWafPolicy>::namespaced(client.clone(), ns)
        .get_opt(name)
        .await
        .ok()
        .flatten()
}

/// `(status, reason, observedGeneration, message)` of a condition on the ancestor named `ancestor`.
pub async fn condition(
    client: &Client,
    ns: &str,
    name: &str,
    ancestor: &str,
    t: &str,
) -> Option<(String, String, i64, String)> {
    let p = policy(client, ns, name).await?;
    let s = p.status?;
    let a = s
        .ancestors
        .iter()
        .find(|a| a.ancestor_ref.name == ancestor)?;
    let c = a.conditions.iter().find(|c| c.r#type == t)?;
    Some((
        c.status.clone(),
        c.reason.clone(),
        c.observed_generation.unwrap_or(0),
        c.message.clone(),
    ))
}

pub async fn wait_condition(
    client: &Client,
    ns: &str,
    name: &str,
    ancestor: &str,
    t: &str,
    status: &str,
    reason: &str,
) -> (String, String, i64, String) {
    let what = format!("{ns}/{name} {ancestor} {t}={status} ({reason})");
    let mut last = None;
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        let c = condition(client, ns, name, ancestor, t).await;
        if let Some(c) = &c
            && c.0 == status
            && c.1 == reason
        {
            return c.clone();
        }
        last = c.or(last);
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for {what}; last {last:?}"
        );
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}

/// Marks a route's parent as accepted by the Gateway's controller (no gateway controller runs
/// in envtest).
pub async fn accept_route(
    client: &Client,
    kind: &str,
    ns: &str,
    name: &str,
    parents: &[(&str, &str, &str)],
) {
    let parents: Vec<Value> = parents
        .iter()
        .map(|(gns, gname, controller)| {
            json!({
                "parentRef": {"group": "gateway.networking.k8s.io", "kind": "Gateway", "namespace": gns, "name": gname},
                "controllerName": controller,
                "conditions": [{"type": "Accepted", "status": "True", "reason": "Accepted", "message": "",
                                "lastTransitionTime": "2026-12-12T00:00:00Z", "observedGeneration": 1}]
            })
        })
        .collect();
    let api = dyn_api(client, "gateway.networking.k8s.io/v1", kind, Some(ns));
    api.patch_status(
        name,
        &PatchParams::default(),
        &Patch::Merge(json!({"status": {"parents": parents}})),
    )
    .await
    .unwrap_or_else(|e| panic!("route status {ns}/{name}: {e}"));
}

/// An in-process data-plane snapshot sink and the fake Pod that points at it.
pub struct Sink {
    pub name: String,
    pub service: SnapshotSinkService,
    pub server: Option<SinkServer>,
    pub addr: SocketAddr,
}

impl Sink {
    pub async fn start(client: &Client, host: IpAddr, name: &str) -> Sink {
        Self::start_with_registry(client, host, name, fastwaf_core::PluginRegistry::new()).await
    }

    pub async fn start_with_registry(
        client: &Client,
        host: IpAddr,
        name: &str,
        registry: fastwaf_core::PluginRegistry,
    ) -> Sink {
        let listener = tokio::net::TcpListener::bind((host, 0)).await.unwrap();
        let addr = listener.local_addr().unwrap();
        let dir = certs();
        let mut sink_cfg = SinkConfig::new(
            name,
            format!("uid-{name}"),
            "fastwaf-controller.fastwaf-system.svc",
        );
        sink_cfg.registry = registry;
        let service = SnapshotSinkService::new(sink_cfg);
        let server = serve_sink(
            service.clone(),
            listener,
            SinkServerConfig::new(TlsFiles::new(
                dir.join("server.crt"),
                dir.join("server.key"),
                dir.join("ca.crt"),
            )),
        )
        .await
        .unwrap();
        let pods: Api<Pod> = Api::namespaced(client.clone(), CONTROLLER_NS);
        let pod: Pod = serde_json::from_value(json!({
            "metadata": {"name": name, "namespace": CONTROLLER_NS, "labels": {"app.kubernetes.io/component": "dataplane"}},
            "spec": {"automountServiceAccountToken": false, "containers": [{
                "name": "dataplane", "image": "docker.io/franshub/fastwaf:test",
                "ports": [{"name": "snapshot", "containerPort": addr.port()}]
            }]}
        }))
        .unwrap();
        pods.create(&PostParams::default(), &pod).await.unwrap();
        pods.patch_status(
            name,
            &PatchParams::default(),
            &Patch::Merge(json!({"status": {
                "phase": "Running",
                "podIP": host.to_string(),
                "podIPs": [{"ip": host.to_string()}],
                "conditions": [{"type": "Ready", "status": "True", "lastTransitionTime": "2026-12-12T00:00:00Z"}]
            }})),
        )
        .await
        .unwrap();
        Sink {
            name: name.to_owned(),
            service,
            server: Some(server),
            addr,
        }
    }

    pub fn snapshot(&self) -> Option<Arc<fastwaf_snapshot::EngineSnapshot>> {
        self.service.source().load()
    }

    pub async fn stop(mut self, client: &Client) {
        if let Some(s) = self.server.take() {
            s.shutdown().await;
        }
        let pods: Api<Pod> = Api::namespaced(client.clone(), CONTROLLER_NS);
        let _ = pods
            .delete(&self.name, &DeleteParams::default().grace_period(0))
            .await;
    }
}

/// A client of the same user whose requests can be made to fail.
pub struct Flaky {
    pub client: Client,
    /// `GET` requests whose path and query contain this text are answered with 500.
    pub failing: Arc<Mutex<Option<&'static str>>>,
    /// How many were.
    pub failed: Arc<std::sync::atomic::AtomicUsize>,
    server: JoinHandle<()>,
}

impl Drop for Flaky {
    fn drop(&mut self) {
        self.server.abort();
    }
}

impl Flaky {
    pub async fn start(upstream: &Client, failing: &'static str) -> Flaky {
        let failing = Arc::new(Mutex::new(Some(failing)));
        let failed = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let (up, f, n) = (upstream.clone(), Arc::clone(&failing), Arc::clone(&failed));
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let (up, f, n) = (up.clone(), Arc::clone(&f), Arc::clone(&n));
            async move {
                let (mut head, body) = req.into_parts();
                let fails = f.lock().unwrap().is_some_and(|t| {
                    head.method == axum::http::Method::GET && head.uri.to_string().contains(t)
                });
                if fails {
                    n.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return Err(axum::http::StatusCode::INTERNAL_SERVER_ERROR);
                }
                head.headers.remove(axum::http::header::HOST);
                let body = axum::body::to_bytes(body, 16 << 20).await.unwrap();
                let req = axum::http::Request::from_parts(head, body.to_vec().into());
                up.send(req)
                    .await
                    .map(|r| r.map(axum::body::Body::new))
                    .map_err(|_| axum::http::StatusCode::BAD_GATEWAY)
            }
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = tokio::spawn(async move {
            axum::serve(listener, app).await.unwrap();
        });
        Flaky {
            client: Client::try_from(Config::new(url.parse().unwrap())).unwrap(),
            failing,
            failed,
            server,
        }
    }

    /// Waits until `n` requests have failed.
    pub async fn failures(&self, n: usize) {
        eventually("requests that fail", || async {
            (self.failed.load(std::sync::atomic::Ordering::Relaxed) >= n).then_some(())
        })
        .await;
    }

    pub fn repair(&self) {
        *self.failing.lock().unwrap() = None;
    }
}

/// A controller instance running in this process.
pub struct Controller {
    pub name: String,
    pub token: CancellationToken,
    pub task: JoinHandle<anyhow::Result<()>>,
    pub admin: Arc<Mutex<Option<SocketAddr>>>,
}

/// Adjusts the controller configuration of a test controller.
pub type TuneFn = Arc<dyn Fn(&mut ControllerConfig) + Send + Sync>;

/// Plugins, licensing, clock and configuration changes of a controller under test.
#[derive(Clone)]
pub struct Setup {
    pub plugins: ControllerPlugins,
    pub entitlements: Arc<dyn Entitlements>,
    pub license_state: Option<Arc<dyn LicenseStateStore>>,
    pub clock: Option<fastwaf_controller::controller::ClockFn>,
    pub tune: Option<TuneFn>,
}

impl Setup {
    pub fn community() -> Setup {
        Setup {
            plugins: ControllerPlugins::community(std::env::temp_dir()),
            entitlements: Arc::new(CommunityEntitlements::new()),
            license_state: None,
            clock: None,
            tune: None,
        }
    }
}

/// The controller RBAC from the generator, bound to the `fastwaf-controller` user.
pub fn rbac_objects() -> Vec<Value> {
    fastwaf_controller::rbac::rbac_objects(&fastwaf_controller::rbac::RbacOptions {
        namespace: CONTROLLER_NS.into(),
        subject: fastwaf_controller::rbac::RbacSubject::User("fastwaf-controller".into()),
        watch_namespaces: Vec::new(),
        license_secret: Some("fastwaf-license".into()),
        traefik_patch: true,
        service_account: false,
        lease_name: "fastwaf-controller".into(),
        ..Default::default()
    })
}

/// The namespaced controller RBAC (`watchNamespaces: [shop, infra]`, glue namespaces derived)
/// bound to the [`SCOPED_USER`] user; object names start with [`SCOPED_USER`].
pub fn scoped_rbac_objects() -> Vec<Value> {
    fastwaf_controller::rbac::rbac_objects(&fastwaf_controller::rbac::RbacOptions {
        name: SCOPED_USER.into(),
        namespace: CONTROLLER_NS.into(),
        subject: fastwaf_controller::rbac::RbacSubject::User(SCOPED_USER.into()),
        watch_namespaces: vec!["shop".into(), "infra".into()],
        traefik_patch: true,
        service_account: false,
        lease_name: "fastwaf-controller".into(),
        ..Default::default()
    })
}

impl Controller {
    pub async fn start(client: &Client, name: &str, attach: RouteAttachment) -> Controller {
        Self::start_with(client, name, attach, Setup::community()).await
    }

    pub async fn start_with(
        client: &Client,
        name: &str,
        attach: RouteAttachment,
        setup: Setup,
    ) -> Controller {
        let dir = certs();
        let mut cfg = ControllerConfig {
            pod: PodIdentity {
                name: name.to_owned(),
                namespace: CONTROLLER_NS.to_owned(),
                uid: String::new(),
            },
            ..ControllerConfig::default()
        };
        cfg.leader_election = LeaderElectionSettings {
            lease_name: "fastwaf-controller".to_owned(),
            lease_seconds: 4,
            renew_seconds: 3,
            retry_seconds: 1,
        };
        cfg.listen.admin = "127.0.0.1:0".parse().unwrap();
        cfg.tls.snapshot = SnapshotTls {
            cert_file: dir.join("controller.crt"),
            key_file: dir.join("controller.key"),
            ca_file: dir.join("ca.crt"),
        };
        cfg.reconcile = ReconcileSettings {
            debounce_millis: 100,
            resync_seconds: 3,
            status_millis: 300,
        };
        cfg.traefik.route_attachment = attach;
        cfg.cve_packs.source = PackSource::External;
        cfg.log_format = "text".to_owned();
        if let Some(tune) = &setup.tune {
            tune(&mut cfg);
        }
        let admin = Arc::new(Mutex::new(None));
        let a2 = Arc::clone(&admin);
        let options = ControllerOptions {
            builtin_rules: None,
            serve_admin: true,
            on_admin: Some(Arc::new(move |addr| *a2.lock().unwrap() = Some(addr))),
            license_state: setup.license_state,
            clock: setup.clock,
            ..ControllerOptions::default()
        };
        let token = CancellationToken::new();
        let task = tokio::spawn(fastwaf_controller::run_controller_with(
            client.clone(),
            setup.plugins,
            setup.entitlements,
            cfg,
            token.clone(),
            options,
        ));
        Controller {
            name: name.to_owned(),
            token,
            task,
            admin,
        }
    }

    pub async fn metrics(&self) -> String {
        let Some(addr) = *self.admin.lock().unwrap() else {
            return String::new();
        };
        let Ok(mut s) = tokio::net::TcpStream::connect(addr).await else {
            return String::new();
        };
        let _ = s
            .write_all(b"GET /metrics HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .await;
        let mut out = String::new();
        let _ = s.read_to_string(&mut out).await;
        out
    }

    /// Value of a metric line starting with `prefix` (0 when absent).
    pub async fn metric(&self, prefix: &str) -> f64 {
        self.metrics()
            .await
            .lines()
            .find(|l| l.starts_with(prefix))
            .and_then(|l| l.rsplit(' ').next())
            .and_then(|v| v.parse().ok())
            .unwrap_or(0.0)
    }

    pub async fn stop(self) {
        self.token.cancel();
        let r = tokio::time::timeout(Duration::from_secs(30), self.task).await;
        match r {
            Ok(Ok(Ok(()))) => {}
            other => panic!("controller {} did not stop cleanly: {other:?}", self.name),
        }
    }
}
