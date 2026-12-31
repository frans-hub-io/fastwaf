//! Reconciles against a fake API server that answers from a map of objects.

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};

use super::*;
use crate::certs::tests::test_ca;
use crate::provision::object_name;
use crate::tenancy::{ENDPOINTSLICE_CONTROLLER, MANAGED_BY_LABEL};
use crate::waf::tests::TestWaf;

const SYSTEM: &str = "fastwaf-system";

#[derive(Clone, Copy)]
enum Fault {
    Status(u16),
    Hang,
}

#[derive(Default)]
struct Objects {
    /// By API path.
    objects: BTreeMap<String, Value>,
    /// Method, path prefix and what happens to such requests.
    faults: Vec<(Method, String, Fault)>,
    log: Vec<(Method, String)>,
    uids: u32,
}

type Shared = Arc<Mutex<Objects>>;

/// Ends of the collection paths the controller lists.
const COLLECTIONS: [&str; 22] = [
    "/gatewayclasses",
    "/gateways",
    "/httproutes",
    "/grpcroutes",
    "/backendtlspolicies",
    "/fastwafproxyconfigs",
    "/fastwafroutepolicies",
    "/tlsroutes",
    "/tcproutes",
    "/udproutes",
    "/referencegrants",
    "/fastwafbrokerpolicies",
    "/fastwaflistenerpolicies",
    "/fastwaflisteneroverrides",
    "/services",
    "/v1/namespaces",
    "/endpointslices",
    "/pods",
    "/deployments",
    "/networkpolicies",
    "/poddisruptionbudgets",
    "/events",
];

const FASTWAF_API: &str = "/apis/fastwaf.franshub.io/v1beta1";

/// What the API server says it serves under `path`.
fn serve(api: &Shared, path: &str, plurals: &[&str]) {
    let resources: Vec<Value> = plurals
        .iter()
        .map(|p| json!({"name": p, "singularName": "", "namespaced": true, "kind": p, "verbs": ["create", "delete", "get", "list", "patch", "update", "watch"]}))
        .collect();
    let list = json!({"kind": "APIResourceList", "apiVersion": "v1", "groupVersion": path.trim_start_matches("/apis/"), "resources": resources});
    api.lock().unwrap().objects.insert(path.to_owned(), list);
}

fn merge(into: &mut Value, patch: &Value) {
    let Some(p) = patch.as_object() else {
        *into = patch.clone();
        return;
    };
    if !into.is_object() {
        *into = json!({});
    }
    for (k, v) in p {
        if v.is_null() {
            into.as_object_mut().unwrap().remove(k);
        } else {
            merge(&mut into[k], v);
        }
    }
}

fn failure(code: u16) -> Response {
    let reason = match code {
        403 => "Forbidden",
        404 => "NotFound",
        _ => "InternalError",
    };
    let body = json!({"kind": "Status", "apiVersion": "v1", "metadata": {}, "status": "Failure", "message": "refused by the test", "reason": reason, "code": code});
    (StatusCode::from_u16(code).unwrap(), body.to_string()).into_response()
}

async fn answer(State(s): State<Shared>, method: Method, uri: Uri, body: Bytes) -> Response {
    let path = uri.path().to_owned();
    let fault = {
        let mut s = s.lock().unwrap();
        s.log.push((method.clone(), path.clone()));
        s.faults
            .iter()
            .find(|(m, p, _)| *m == method && path.starts_with(p.as_str()))
            .map(|(_, _, f)| *f)
    };
    match fault {
        Some(Fault::Status(code)) => return failure(code),
        Some(Fault::Hang) => std::future::pending::<()>().await,
        None => {}
    }
    let mut s = s.lock().unwrap();
    match method {
        Method::GET if uri.query().is_some_and(|q| q.contains("watch=")) => {
            drop(s);
            std::future::pending().await
        }
        Method::GET => match s.objects.get(&path) {
            Some(o) => o.to_string().into_response(),
            None if COLLECTIONS.iter().any(|c| path.ends_with(c)) => {
                let items: Vec<&Value> = s
                    .objects
                    .iter()
                    .filter(|(p, _)| p.rsplit('/').nth(1) == path.rsplit('/').next())
                    .map(|(_, o)| o)
                    .collect();
                json!({"metadata": {"resourceVersion": "1"}, "items": items})
                    .to_string()
                    .into_response()
            }
            None => failure(404),
        },
        Method::PATCH => {
            let new: Value = serde_json::from_slice(&body).unwrap();
            if let Some(object) = path.strip_suffix("/status") {
                let Some(o) = s.objects.get_mut(object) else {
                    return failure(404);
                };
                merge(&mut o["status"], &new["status"]);
                return o.to_string().into_response();
            }
            let uid = match s.objects.get(&path) {
                Some(old) => old["metadata"]["uid"].clone(),
                None => {
                    s.uids += 1;
                    json!(format!("made-{}", s.uids))
                }
            };
            let mut o = new;
            o["metadata"]["uid"] = uid;
            let out = o.to_string();
            s.objects.insert(path, o);
            out.into_response()
        }
        Method::DELETE => match s.objects.remove(&path) {
            Some(o) => o.to_string().into_response(),
            None => failure(404),
        },
        _ => String::from_utf8(body.to_vec()).unwrap().into_response(),
    }
}

fn fill<K>(writer: &mut reflector::store::Writer<K>, objects: Vec<K>)
where
    K: Resource + Clone + 'static,
    K::DynamicType: Eq + std::hash::Hash + Clone,
{
    writer.apply_watcher_event(&watcher::Event::Init);
    for o in objects {
        writer.apply_watcher_event(&watcher::Event::InitApply(o));
    }
    writer.apply_watcher_event(&watcher::Event::InitDone);
}

struct Harness {
    api: Shared,
    client: Client,
    tenancy: crate::tenancy::TenancyConfig,
    ctl: Ctl,
    waf: Arc<TestWaf>,
}

impl Harness {
    async fn new() -> Harness {
        fastwaf_snapshot::tls::ensure_crypto_provider();
        let api = Shared::default();
        let app = axum::Router::new()
            .fallback(answer)
            .with_state(Arc::clone(&api));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = Client::try_from(kube::Config::new(url.parse().unwrap())).unwrap();
        let tenancy = crate::DataPlaneTemplate::default().tenancy;
        let waf = Arc::new(TestWaf::default());
        let ctl = controller(&client, &api, &tenancy, &waf);
        let h = Harness {
            api,
            client,
            tenancy,
            ctl,
            waf,
        };
        h.put(
            "/apis/gateway.networking.k8s.io/v1/gatewayclasses/fastwaf",
            json!({"metadata": {"name": "fastwaf", "generation": 1}, "spec": {"controllerName": CONTROLLER_NAME}}),
        );
        h.put(
            "/api/v1/namespaces/app",
            json!({"metadata": {"name": "app", "labels": {crate::tenancy::CLASS_LABEL: "fastwaf"}}}),
        );
        h.certificate("cert");
        serve(
            &h.api,
            "/apis/gateway.networking.k8s.io/v1",
            &[
                "gatewayclasses",
                "gateways",
                "httproutes",
                "grpcroutes",
                "backendtlspolicies",
                "tlsroutes",
                "tcproutes",
                "udproutes",
            ],
        );
        serve(
            &h.api,
            "/apis/gateway.networking.k8s.io/v1beta1",
            &["referencegrants"],
        );
        serve(&h.api, FASTWAF_API, &ALL_POLICIES);
        h
    }

    /// Runs the whole controller against the fake API server.
    fn run(&self) -> Running {
        let admin = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let mut cfg = self.ctl.cfg.clone();
        cfg.admin = admin;
        let stop = CancellationToken::new();
        let waf = WafHandle(self.waf.clone());
        tokio::spawn(run(cfg, self.client.clone(), waf, stop.clone()));
        Running { admin, stop }
    }

    fn put(&self, path: &str, object: Value) {
        self.api
            .lock()
            .unwrap()
            .objects
            .insert(path.to_owned(), object);
    }

    fn get(&self, path: &str) -> Option<Value> {
        self.api.lock().unwrap().objects.get(path).cloned()
    }

    fn fault(&self, method: Method, path: &str, fault: Fault) {
        self.api
            .lock()
            .unwrap()
            .faults
            .push((method, path.to_owned(), fault));
    }

    fn heal(&self) {
        self.api.lock().unwrap().faults.clear();
    }

    fn calls(&self, method: &Method, path: &str) -> usize {
        self.api
            .lock()
            .unwrap()
            .log
            .iter()
            .filter(|(m, p)| m == method && p.starts_with(path))
            .count()
    }

    fn certificate(&self, name: &str) {
        self.put(
            &secret_path("app", name),
            json!({
                "apiVersion": "v1", "kind": "Secret",
                "metadata": {"namespace": "app", "name": name, "uid": format!("uid-{name}"), "resourceVersion": "1"},
                "type": "kubernetes.io/tls",
                "data": {
                    "tls.crt": k8s_openapi::ByteString(test_ca("server.crt").into_bytes()),
                    "tls.key": k8s_openapi::ByteString(test_ca("server.key").into_bytes()),
                }
            }),
        );
    }

    /// A Gateway with one TLS listener per certificate.
    fn gateway(&self, name: &str, created: &str, certs: &[String]) -> NsName {
        let listeners: Vec<Value> = certs
            .iter()
            .enumerate()
            .map(|(i, c)| {
                json!({
                    "name": format!("l{i}"), "port": 8883, "protocol": "TLS",
                    "hostname": format!("h{i}.example.com"),
                    "tls": {"certificateRefs": [{"name": c}]}
                })
            })
            .collect();
        self.put(
            &gateway_path(name),
            json!({
                "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
                "metadata": {"namespace": "app", "name": name, "uid": format!("uid-{name}"), "generation": 1, "creationTimestamp": created},
                "spec": {"gatewayClassName": "fastwaf", "listeners": listeners}
            }),
        );
        NsName::new("app", name)
    }

    /// The same cluster with a new leader that has read nothing yet.
    fn restart(&mut self) {
        self.ctl = controller(&self.client, &self.api, &self.tenancy, &self.waf);
    }

    /// Two passes with fresh caches, as after watch events.
    async fn settle(&mut self) {
        for _ in 0..2 {
            self.ctl.watches = watches(&self.client, &self.api);
            tokio::time::timeout(Duration::from_secs(25), self.ctl.reconcile())
                .await
                .expect("the reconcile loop is held up");
        }
        self.ctl.watches = watches(&self.client, &self.api);
    }

    /// Fresh caches; what is known about the served kinds stays.
    fn relist(&mut self) {
        let mut fresh = watches(&self.client, &self.api);
        std::mem::swap(&mut fresh.kinds, &mut self.ctl.watches.kinds);
        fresh.kinds.preload(stores(&self.api));
        self.ctl.watches = fresh;
    }

    fn condition(&self, gateway: &str, type_: &str) -> (String, String, String) {
        let g = self.get(&gateway_path(gateway)).unwrap();
        g["status"]["conditions"]
            .as_array()
            .and_then(|cs| cs.iter().find(|c| c["type"] == type_))
            .map(|c| {
                let s = |k: &str| c[k].as_str().unwrap_or_default().to_owned();
                (s("status"), s("reason"), s("message"))
            })
            .unwrap_or_else(|| panic!("no {type_} in {g}"))
    }

    /// Snapshots published for `gateway` by the current leader.
    fn published(&self, gateway: &NsName) -> u64 {
        self.ctl
            .leading
            .as_ref()
            .and_then(|l| l.pushers.get(gateway))
            .map_or(0, |p| p.sequence)
    }
}

const ALL_POLICIES: [&str; 5] = [
    "fastwafbrokerpolicies",
    "fastwaflistenerpolicies",
    "fastwaflisteneroverrides",
    "fastwafproxyconfigs",
    "fastwafroutepolicies",
];

struct Running {
    admin: SocketAddr,
    stop: CancellationToken,
}

impl Drop for Running {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Running {
    /// Status code and body of `/readyz`; `(0, "")` before the server listens.
    async fn readyz(&self) -> (u16, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let Ok(mut c) = tokio::net::TcpStream::connect(self.admin).await else {
            return (0, String::new());
        };
        let request = "GET /readyz HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        c.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        c.read_to_string(&mut answer).await.unwrap();
        let code = answer.split(' ').nth(1).unwrap().parse().unwrap();
        let body = answer.split("\r\n\r\n").nth(1).unwrap_or_default();
        (code, body.to_owned())
    }

    /// Waits until `/readyz` answers `code` with `text` in the body.
    async fn until(&self, code: u16, text: &str) {
        let mut last = (0, String::new());
        for _ in 0..200 {
            last = self.readyz().await;
            if last.0 == code && last.1.contains(text) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("/readyz never answered {code} with {text:?}, last {last:?}");
    }

    /// Fails when `/readyz` answers 200 within `time`.
    async fn stays_not_ready(&self, time: Duration) {
        let end = Instant::now() + time;
        while Instant::now() < end {
            let (code, body) = self.readyz().await;
            assert_ne!(code, 200, "Ready although the kinds are not known: {body}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn secret_path(ns: &str, name: &str) -> String {
    format!("/api/v1/namespaces/{ns}/secrets/{name}")
}

fn gateway_path(name: &str) -> String {
    format!("/apis/gateway.networking.k8s.io/v1/namespaces/app/gateways/{name}")
}

fn data_plane(gateway: &NsName) -> [String; 4] {
    let name = object_name(gateway);
    [
        format!("/apis/apps/v1/namespaces/{SYSTEM}/deployments/{name}"),
        format!("/api/v1/namespaces/{SYSTEM}/services/{name}"),
        format!("/apis/networking.k8s.io/v1/namespaces/{SYSTEM}/networkpolicies/{name}"),
        format!("/apis/policy/v1/namespaces/{SYSTEM}/poddisruptionbudgets/{name}"),
    ]
}

fn listed<T: DeserializeOwned>(api: &Shared, plural: &str) -> Vec<T> {
    api.lock()
        .unwrap()
        .objects
        .iter()
        .filter(|(p, _)| p.rsplit('/').nth(1) == Some(plural))
        .map(|(_, o)| serde_json::from_value(o.clone()).unwrap())
        .collect()
}

fn stores(api: &Shared) -> BTreeMap<Kind, Store<DynamicObject>> {
    Kind::ALL
        .into_iter()
        .map(|k| (k, dynamic(api, &k.resource())))
        .collect()
}

fn typed<K>(api: &Shared, plural: &str) -> Store<K>
where
    K: Resource<DynamicType = ()> + Clone + DeserializeOwned + 'static,
{
    let (store, mut writer) = reflector::store();
    fill(&mut writer, listed(api, plural));
    store
}

fn dynamic(api: &Shared, ar: &ApiResource) -> Store<DynamicObject> {
    let mut writer = reflector::store::Writer::<DynamicObject>::new(ar.clone());
    fill(&mut writer, listed(api, &ar.plural));
    writer.as_reader()
}

fn watches(client: &Client, api: &Shared) -> Watches {
    let mut kinds = Kinds::new(client.clone(), Arc::default(), CancellationToken::new());
    kinds.preload(stores(api));
    Watches {
        kinds,
        services: typed(api, "services"),
        namespaces: typed(api, "namespaces"),
        endpoint_slices: {
            let (store, mut writer) = reflector::store();
            let mut slices: Vec<EndpointSlice> = listed(api, "endpointslices");
            slices.iter_mut().for_each(endpoints::judge);
            fill(&mut writer, slices);
            store
        },
        pods: typed(api, "pods"),
        deployments: typed(api, "deployments"),
        network_policies: typed(api, "networkpolicies"),
        pdbs: typed(api, "poddisruptionbudgets"),
    }
}

fn controller(
    client: &Client,
    api: &Shared,
    tenancy: &crate::tenancy::TenancyConfig,
    waf: &Arc<TestWaf>,
) -> Ctl {
    let certs = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../fastwaf-snapshot/tests/certs");
    let mut cfg = with_env_defaults(GatewayControllerConfig {
        namespace: SYSTEM.into(),
        gateway_namespaces: vec!["app".into()],
        class_name: "fastwaf".into(),
        dataplane: crate::DataPlaneTemplate::default(),
        snapshot_tls: fastwaf_snapshot::TlsFiles::new(
            certs.join("controller.crt"),
            certs.join("controller.key"),
            certs.join("ca.crt"),
        ),
        admin: "127.0.0.1:0".parse().unwrap(),
    })
    .unwrap();
    cfg.dataplane.tenancy = tenancy.clone();
    let ca = crate::identity::tests::test_ca();
    Ctl {
        client: client.clone(),
        cfg,
        watches: watches(client, api),
        identity: "test".into(),
        issuer: (Some(Ok(Arc::new(ca))), Some(Instant::now())),
        secrets: RefCache::new(1, b"salt".to_vec()),
        client_cas: RefCache::new(1, Vec::new()),
        logins: RefCache::new(1, Vec::new()),
        endpoints: EndpointGuard::default(),
        notify: Arc::default(),
        bundle: (Some("v1.7.1".into()), Some(Instant::now())),
        leading: Some(Leading::new(1)),
        recorder: Recorder::new(
            client.clone(),
            Reporter {
                controller: FIELD_MANAGER.into(),
                instance: None,
            },
        ),
        metrics: Arc::new(ControllerMetrics::default()),
        readiness: Arc::new(Readiness::new(WafHandle(waf.clone()))),
        waf: WafHandle(waf.clone()),
    }
}

fn names(prefix: &str, n: usize) -> Vec<String> {
    (0..n).map(|i| format!("{prefix}-{i}")).collect()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failed_read_leaves_the_data_plane_as_it_is() {
    let mut h = Harness::new().await;
    h.certificate("mine");
    let a = h.gateway("a", "2026-01-01T00:00:00Z", &["cert".into()]);
    let b = h.gateway("b", "2026-01-02T00:00:00Z", &["mine".into()]);
    h.settle().await;
    let before: Vec<Value> = data_plane(&a).iter().map(|p| h.get(p).unwrap()).collect();
    assert_eq!(h.published(&a), 1);

    h.restart();
    h.fault(Method::GET, &secret_path("app", "cert"), Fault::Status(403));
    h.settle().await;
    let after: Vec<Option<Value>> = data_plane(&a).iter().map(|p| h.get(p)).collect();
    assert_eq!(after, before.into_iter().map(Some).collect::<Vec<_>>());
    assert_eq!(h.published(&a), 0, "nothing is known, so nothing is pushed");
    let (status, reason, message) = h.condition("a", "Programmed");
    assert_eq!((status.as_str(), reason.as_str()), ("False", "Pending"));
    assert!(
        message.contains("app/cert") && message.contains("403"),
        "{message}"
    );
    assert_eq!(h.condition("a", "Accepted").0, "True");
    assert_eq!(h.published(&b), 1, "other Gateways go on");

    let c = h.gateway("c", "2026-01-03T00:00:00Z", &["cert".into()]);
    h.settle().await;
    assert!(
        data_plane(&c).iter().all(|p| h.get(p).is_none()),
        "a new Gateway gets no data plane before its references are read"
    );

    h.heal();
    h.restart();
    h.settle().await;
    assert_eq!((h.published(&a), h.published(&c)), (1, 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deleted_certificate_keeps_the_service_and_unbinds_the_listener() {
    let mut h = Harness::new().await;
    let a = h.gateway("a", "2026-01-01T00:00:00Z", &["cert".into()]);
    h.settle().await;
    let service = h.get(&data_plane(&a)[1]).unwrap();
    h.api
        .lock()
        .unwrap()
        .objects
        .remove(&secret_path("app", "cert"));
    h.restart();
    h.settle().await;
    assert_eq!(h.get(&data_plane(&a)[1]), Some(service));
    let gp = &h.ctl.leading.as_ref().unwrap().pushers[&a];
    let manifest = gp.pusher.published().expect("an empty snapshot is pushed");
    assert!(
        manifest
            .objects
            .iter()
            .all(|o| o.kind != fastwaf_snapshot::ObjectKind::GwTlsCert),
        "{manifest:?}"
    );
    assert_eq!(h.condition("a", "Programmed").0, "False");

    h.api.lock().unwrap().objects.remove(&gateway_path("a"));
    h.settle().await;
    assert!(data_plane(&a).iter().all(|p| h.get(p).is_none()));
}

#[tokio::test(flavor = "multi_thread")]
async fn references_of_a_refused_gateway_are_never_read() {
    let mut h = Harness::new().await;
    h.tenancy.max_gateways_per_namespace = 1;
    h.restart();
    let a = h.gateway("a", "2026-01-01T00:00:00Z", &["cert".into()]);
    h.gateway("b", "2026-01-02T00:00:00Z", &names("many", 20));
    h.settle().await;
    assert_eq!(h.published(&a), 1);
    assert_eq!(h.condition("b", "Accepted").0, "False");
    assert_eq!(h.calls(&Method::GET, &secret_path("app", "many-")), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn reads_that_hang_do_not_hold_up_other_gateways() {
    let mut h = Harness::new().await;
    let a = h.gateway("a", "2026-01-01T00:00:00Z", &["cert".into()]);
    h.gateway("b", "2026-01-02T00:00:00Z", &names("slow", 60));
    h.fault(Method::GET, &secret_path("app", "slow-"), Fault::Hang);
    h.settle().await;
    assert_eq!(h.published(&a), 1);
    assert_eq!(h.condition("a", "Accepted").0, "True");
    assert_eq!(h.condition("b", "Programmed").1, "Pending");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_object_whose_owner_cannot_be_read_is_not_taken() {
    let mut h = Harness::new().await;
    let a = h.gateway("a", "2026-01-01T00:00:00Z", &["cert".into()]);
    let service = &data_plane(&a)[1];
    let theirs = json!({
        "apiVersion": "v1", "kind": "Service",
        "metadata": {"namespace": "elsewhere", "name": object_name(&a), "uid": "theirs", "annotations": {provision::GATEWAY_ANNOTATION: "other/x"}},
        "spec": {}
    });
    h.put(service, theirs.clone());
    h.fault(Method::GET, service, Fault::Status(500));
    h.settle().await;
    assert_eq!(h.get(service), Some(theirs.clone()));
    assert_eq!(h.calls(&Method::PATCH, service), 0);
    let (status, _, message) = h.condition("a", "Programmed");
    assert_eq!(status, "False");
    assert!(message.contains("500"), "{message}");

    h.heal();
    h.settle().await;
    assert_eq!(h.get(service), Some(theirs));
    assert!(h.condition("a", "Programmed").2.contains("other/x"));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_proxy_certificate_secret_of_another_gateway_is_not_overwritten() {
    let mut h = Harness::new().await;
    let a = h.gateway("a", "2026-01-01T00:00:00Z", &["cert".into()]);
    let secret = secret_path(SYSTEM, &identity::secret_name(&object_name(&a)));
    let theirs = json!({
        "apiVersion": "v1", "kind": "Secret",
        "metadata": {"namespace": SYSTEM, "name": "x", "uid": "theirs", "annotations": {provision::GATEWAY_ANNOTATION: "other/x"}}
    });
    h.put(&secret, theirs.clone());
    h.settle().await;
    assert_eq!(h.get(&secret), Some(theirs));

    h.restart();
    h.api.lock().unwrap().objects.remove(&secret);
    h.fault(Method::GET, &secret, Fault::Status(500));
    h.settle().await;
    assert_eq!(h.calls(&Method::PATCH, &secret), 0);
    h.heal();
    h.restart();
    h.settle().await;
    assert!(h.get(&secret).is_some());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_recreated_gateway_does_not_inherit_the_data_plane_while_reads_fail() {
    let mut h = Harness::new().await;
    let a = h.gateway("a", "2026-01-01T00:00:00Z", &["cert".into()]);
    h.settle().await;
    h.gateway("a", "2026-01-05T00:00:00Z", &["new".into()]);
    h.api
        .lock()
        .unwrap()
        .objects
        .get_mut(&gateway_path("a"))
        .unwrap()["metadata"]["uid"] = json!("uid-second");
    h.fault(Method::GET, &secret_path("app", "new"), Fault::Status(500));
    h.settle().await;
    assert!(data_plane(&a).iter().all(|p| h.get(p).is_none()));
    assert!(h.ctl.leading.as_ref().unwrap().pushers.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn the_controller_is_not_ready_before_it_knows_which_kinds_are_served() {
    for path in [FASTWAF_API, "/apis/gateway.networking.k8s.io/v1beta1"] {
        let h = Harness::new().await;
        h.fault(Method::GET, path, Fault::Status(500));
        let c = h.run();
        c.stays_not_ready(Duration::from_secs(2)).await;
        c.until(503, "500").await;
        assert_eq!(h.calls(&Method::GET, "/apis/coordination.k8s.io"), 0);
        h.heal();
        c.until(200, "ok").await;
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_policy_kind_that_is_not_served_is_waited_for() {
    let h = Harness::new().await;
    serve(&h.api, FASTWAF_API, &ALL_POLICIES[1..]);
    let c = h.run();
    c.stays_not_ready(Duration::from_secs(2)).await;
    c.until(503, "FastWafBrokerPolicy").await;
    assert_eq!(h.calls(&Method::GET, "/apis/coordination.k8s.io"), 0);
    serve(&h.api, FASTWAF_API, &ALL_POLICIES);
    c.until(200, "ok").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn objects_of_the_old_format_are_waited_for_before_the_election() {
    let h = Harness::new().await;
    let path = format!("{FASTWAF_API}/namespaces/app/fastwaflistenerpolicies/edge");
    let policy = |limits: Value| {
        json!({
            "apiVersion": "fastwaf.franshub.io/v1beta1", "kind": "FastWafListenerPolicy",
            "metadata": {"namespace": "app", "name": "edge", "uid": "uid-edge", "generation": 1},
            "spec": {"targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "a"}], "limits": limits}
        })
    };
    h.put(&path, policy(json!({"allowCidrs": ["203.0.113.0/24"]})));
    let c = h.run();
    c.until(
        503,
        "FastWafListenerPolicy app/edge (spec.limits.allowCidrs)",
    )
    .await;
    c.stays_not_ready(Duration::from_secs(1)).await;
    assert_eq!(h.calls(&Method::GET, "/apis/coordination.k8s.io"), 0);
    h.put(&path, policy(json!({"allowCIDRs": ["203.0.113.0/24"]})));
    c.until(200, "ok").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn the_controller_is_ready_only_together_with_its_waf_source() {
    let h = Harness::new().await;
    let set = |why: Option<&str>| *h.waf.not_ready.lock().unwrap() = why.map(str::to_owned);
    set(Some("a policy is not converted"));
    let c = h.run();
    c.until(503, "a policy is not converted").await;
    c.stays_not_ready(Duration::from_secs(2)).await;
    set(None);
    c.until(200, "ok").await;
}

fn policy_path(name: &str) -> String {
    format!("/apis/fastwaf.franshub.io/v1beta1/namespaces/app/fastwafbrokerpolicies/{name}")
}

#[tokio::test(flavor = "multi_thread")]
async fn policies_that_disappear_with_their_kind_stay_in_force() {
    let mut h = Harness::new().await;
    let a = h.gateway("a", "2026-01-01T00:00:00Z", &["cert".into()]);
    h.put(
        "/api/v1/namespaces/app/services/broker",
        json!({
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"namespace": "app", "name": "broker", "uid": "uid-broker"},
            "spec": {"clusterIP": "198.51.100.10", "selector": {"app": "broker"}, "ports": [{"name": "p", "port": 1883}]}
        }),
    );
    h.put(
        "/apis/gateway.networking.k8s.io/v1/namespaces/app/tlsroutes/r",
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "TLSRoute",
            "metadata": {"namespace": "app", "name": "r", "uid": "uid-r", "generation": 1, "creationTimestamp": "2026-01-01T00:00:00Z"},
            "spec": {"parentRefs": [{"name": "a"}], "hostnames": ["h0.example.com"], "rules": [{"backendRefs": [{"name": "broker", "port": 1883}]}]}
        }),
    );
    let policy = json!({
        "apiVersion": "fastwaf.franshub.io/v1beta1", "kind": "FastWafBrokerPolicy",
        "metadata": {"namespace": "app", "name": "p", "uid": "uid-p", "generation": 1},
        "spec": {"targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "TLSRoute", "name": "r"}], "mqtt": {"default": "DENY"}}
    });
    let has_policy = |h: &Harness| {
        let gp = &h.ctl.leading.as_ref().unwrap().pushers[&a];
        let m = gp.pusher.published().unwrap();
        m.objects
            .iter()
            .any(|o| o.kind == fastwaf_snapshot::ObjectKind::GwPolicy)
    };
    h.put(&policy_path("p"), policy.clone());
    h.relist();
    h.ctl.pass().await;
    assert!(h.ctl.readiness.problem().is_none());
    assert!(has_policy(&h));

    h.api.lock().unwrap().objects.remove(&policy_path("p"));
    h.fault(Method::GET, FASTWAF_API, Fault::Status(500));
    h.relist();
    h.ctl.pass().await;
    assert!(has_policy(&h), "why the policy is gone is not known");
    assert!(h.ctl.readiness.problem().unwrap().contains("500"));

    h.heal();
    serve(&h.api, FASTWAF_API, &ALL_POLICIES[1..]);
    h.ctl.pass().await;
    assert!(has_policy(&h), "its kind is gone");
    let why = h.ctl.readiness.problem().unwrap();
    assert!(why.contains("FastWafBrokerPolicy"), "{why}");

    h.put(&policy_path("p"), policy);
    serve(&h.api, FASTWAF_API, &ALL_POLICIES);
    for _ in 0..100 {
        h.ctl.watches.kinds.expire();
        h.ctl.pass().await;
        if h.ctl.readiness.problem().is_none() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(h.ctl.readiness.problem().is_none());
    assert!(has_policy(&h));

    h.api.lock().unwrap().objects.remove(&policy_path("p"));
    h.relist();
    h.ctl.pass().await;
    assert!(
        !has_policy(&h),
        "a policy that is deleted no longer applies"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_later_discovery_error_does_not_stop_the_controller() {
    let mut h = Harness::new().await;
    let a = h.gateway("a", "2026-01-01T00:00:00Z", &["cert".into()]);
    h.relist();
    h.fault(
        Method::GET,
        "/apis/gateway.networking.k8s.io/v1beta1",
        Fault::Status(500),
    );
    h.ctl.watches.kinds.expire();
    h.ctl.pass().await;
    assert!(h.ctl.readiness.problem().is_none());
    assert_eq!(h.published(&a), 1);
}

/// A Service with a selector, one ready pod at `address` in its EndpointSlice, and a TLSRoute
/// to it on the Gateway app/a.
fn backend(h: &Harness, ns: &str, name: &str, address: &str) {
    h.put(
        &format!("/api/v1/namespaces/{ns}"),
        json!({"metadata": {"name": ns, "labels": {crate::tenancy::CLASS_LABEL: "fastwaf"}}}),
    );
    h.put(
        &format!("/api/v1/namespaces/{ns}/services/{name}"),
        json!({
            "apiVersion": "v1", "kind": "Service",
            "metadata": {"namespace": ns, "name": name, "uid": format!("uid-{name}")},
            "spec": {"clusterIP": "198.51.100.10", "selector": {"app": name}, "ports": [{"name": "p", "port": 1883}]}
        }),
    );
    h.put(
        &format!("/apis/gateway.networking.k8s.io/v1/namespaces/{ns}/tlsroutes/{name}"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "TLSRoute",
            "metadata": {"namespace": ns, "name": name, "uid": format!("uid-route-{name}"), "generation": 1, "creationTimestamp": "2026-01-01T00:00:00Z"},
            "spec": {"parentRefs": [{"name": "a", "namespace": "app"}], "hostnames": [format!("{name}.example.com")], "rules": [{"backendRefs": [{"name": name, "port": 1883}]}]}
        }),
    );
    slice(
        h,
        ns,
        name,
        "1",
        address,
        json!({"kind": "Pod", "namespace": ns, "name": format!("{name}-0"), "uid": format!("pod-{name}")}),
    );
}

fn slice(h: &Harness, ns: &str, service: &str, n: &str, address: &str, target: Value) {
    h.put(
        &slice_path(ns, service, n),
        json!({
            "apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice", "addressType": "IPv4",
            "metadata": {
                "namespace": ns, "name": format!("{service}-{n}"), "uid": format!("uid-slice-{service}-{n}"),
                "creationTimestamp": "2026-01-01T00:00:00Z",
                "labels": {SERVICE_NAME_LABEL: service, MANAGED_BY_LABEL: ENDPOINTSLICE_CONTROLLER}
            },
            "endpoints": [{"addresses": [address], "conditions": {"ready": true}, "targetRef": target}],
            "ports": [{"name": "p", "port": 1883, "protocol": "TCP"}]
        }),
    );
}

fn slice_path(ns: &str, service: &str, n: &str) -> String {
    format!("/apis/discovery.k8s.io/v1/namespaces/{ns}/endpointslices/{service}-{n}")
}

/// Status and message of `ResolvedRefs` of a route.
fn resolved(h: &Harness, ns: &str, route: &str) -> (bool, String) {
    let r = h
        .get(&format!(
            "/apis/gateway.networking.k8s.io/v1/namespaces/{ns}/tlsroutes/{route}"
        ))
        .unwrap();
    let c = r["status"]["parents"][0]["conditions"]
        .as_array()
        .and_then(|cs| cs.iter().find(|c| c["type"] == "ResolvedRefs"))
        .unwrap_or_else(|| panic!("{r}"));
    (
        c["status"] == "True",
        c["message"].as_str().unwrap().to_owned(),
    )
}

/// app/a with one listener open to routes of every namespace.
fn shared_gateway(h: &Harness) {
    h.gateway("a", "2026-01-01T00:00:00Z", &["cert".into()]);
    let mut s = h.api.lock().unwrap();
    let l = &mut s.objects.get_mut(&gateway_path("a")).unwrap()["spec"]["listeners"][0];
    l["hostname"] = json!("*.example.com");
    l["allowedRoutes"] = json!({"namespaces": {"from": "All"}});
}

#[tokio::test(flavor = "multi_thread")]
async fn endpoints_must_be_pods_of_the_services_namespace() {
    let mut h = Harness::new().await;
    shared_gateway(&h);
    for (i, name) in ["good", "bare", "far"].iter().enumerate() {
        backend(&h, "app", name, &format!("203.0.113.{}", i + 1));
    }
    h.relist();
    h.ctl.pass().await;
    for name in ["good", "bare", "far"] {
        assert!(
            resolved(&h, "app", name).0,
            "{:?}",
            resolved(&h, "app", name)
        );
    }
    let far = json!({"kind": "Pod", "namespace": "team", "name": "x", "uid": "x"});
    slice(&h, "app", "bare", "2", "203.0.113.50", Value::Null);
    slice(&h, "app", "far", "2", "203.0.113.51", far);
    h.relist();
    h.ctl.pass().await;
    for name in ["bare", "far"] {
        let (ok, message) = resolved(&h, "app", name);
        assert!(!ok && message.contains("not a pod"), "{message}");
    }
    assert!(resolved(&h, "app", "good").0);
    for name in ["bare", "far"] {
        let path = slice_path("app", name, "2");
        h.api.lock().unwrap().objects.remove(&path);
    }
    h.relist();
    h.ctl.pass().await;
    assert!(
        !resolved(&h, "app", "far").0,
        "the Service is not used again at once"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn no_namespace_influences_the_backends_of_another() {
    let mut h = Harness::new().await;
    shared_gateway(&h);
    backend(&h, "team", "x", "203.0.113.200");
    h.api
        .lock()
        .unwrap()
        .objects
        .remove("/api/v1/namespaces/team/services/x");
    let pod = json!({"kind": "Pod", "namespace": "team", "name": "x-0", "uid": "x"});
    for (n, address) in [("2", "203.0.113.1"), ("3", "203.0.113.2")] {
        slice(&h, "team", "x", n, address, pod.clone());
        let mut s = h.api.lock().unwrap();
        let o = s.objects.get_mut(&slice_path("team", "x", n)).unwrap();
        o["metadata"]["creationTimestamp"] = json!("2020-01-01T00:00:00Z");
        o["ports"] = json!([{"protocol": "TCP"}]);
    }
    slice(&h, "team", "good", "1", "203.0.113.1", Value::Null);
    h.relist();
    h.ctl.pass().await;
    backend(&h, "app", "good", "203.0.113.1");
    h.relist();
    h.ctl.pass().await;
    let r = resolved(&h, "app", "good");
    assert!(r.0, "{}", r.1);

    h.restart();
    h.relist();
    h.ctl.pass().await;
    let r = resolved(&h, "app", "good");
    assert!(r.0, "with a new leader: {}", r.1);
    slice(
        &h,
        "app",
        "good",
        "1",
        "203.0.113.2",
        json!({"kind": "Pod", "namespace": "app", "name": "good-1", "uid": "good-1"}),
    );
    h.relist();
    h.ctl.pass().await;
    let r = resolved(&h, "app", "good");
    assert!(r.0, "with a new pod: {}", r.1);
}

#[test]
fn what_is_cached_of_a_slice_is_bounded() {
    let slice = |endpoints: usize, addresses: usize, ports: i32| -> EndpointSlice {
        let target = json!({"kind": "Pod", "namespace": "app", "name": "p", "uid": "u"});
        let endpoints: Vec<Value> = (0..endpoints)
            .map(|e| {
                let a: Vec<String> = (0..addresses)
                    .map(|a| format!("2001:db8::{e:x}:{a:x}"))
                    .collect();
                json!({"addresses": a, "targetRef": target, "nodeName": "n"})
            })
            .collect();
        let ports: Vec<Value> = (0..ports)
            .map(|p| json!({"name": format!("p{p}"), "port": p}))
            .collect();
        serde_json::from_value(json!({
            "addressType": "IPv6",
            "metadata": {
                "namespace": "app", "name": "s-1",
                "annotations": {"note": "x".repeat(1000)},
                "labels": {SERVICE_NAME_LABEL: "s", MANAGED_BY_LABEL: ENDPOINTSLICE_CONTROLLER}
            },
            "endpoints": endpoints, "ports": ports
        }))
        .unwrap()
    };
    let size = |mut s: EndpointSlice| {
        endpoints::judge(&mut s);
        assert!(s.endpoints.len() == 1);
        serde_json::to_vec(&s).unwrap().len()
    };
    let small = size(slice(1, 1, 1));
    assert!(small < 600, "{small}");
    let full = size(slice(1000, 1, 100));
    assert_eq!(size(slice(3000, 100, 20_000)), full);
    assert!(full < 40_000, "{full}");
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unread_reference_does_not_hold_up_other_listeners_and_policies() {
    let kinds = |h: &Harness, a: &NsName| -> Vec<fastwaf_snapshot::ObjectKind> {
        let gp = &h.ctl.leading.as_ref().unwrap().pushers[a];
        let m = gp.pusher.published().unwrap();
        m.objects.iter().map(|o| o.kind).collect()
    };
    let mut h = Harness::new().await;
    shared_gateway(&h);
    let a = NsName::new("app", "a");
    backend(&h, "app", "good", "203.0.113.1");
    h.relist();
    h.ctl.pass().await;
    assert_eq!(h.published(&a), 1);
    assert!(!kinds(&h, &a).contains(&fastwaf_snapshot::ObjectKind::GwPolicy));

    h.fault(
        Method::GET,
        &secret_path("app", "secret"),
        Fault::Status(403),
    );
    {
        let mut s = h.api.lock().unwrap();
        let g = s.objects.get_mut(&gateway_path("a")).unwrap();
        let mut l = g["spec"]["listeners"][0].clone();
        l["name"] = json!("extra");
        l["hostname"] = json!("extra.example.net");
        l["tls"]["certificateRefs"][0]["name"] = json!("secret");
        g["spec"]["listeners"].as_array_mut().unwrap().push(l);
    }
    h.put(
        &policy_path("p"),
        json!({
            "apiVersion": "fastwaf.franshub.io/v1beta1", "kind": "FastWafBrokerPolicy",
            "metadata": {"namespace": "app", "name": "p", "uid": "uid-p", "generation": 1},
            "spec": {"targetRefs": [{"group": "gateway.networking.k8s.io", "kind": "TLSRoute", "name": "good"}], "mqtt": {"default": "DENY"}}
        }),
    );
    h.relist();
    h.ctl.pass().await;
    assert_eq!(h.published(&a), 2, "the new policy is published");
    assert!(kinds(&h, &a).contains(&fastwaf_snapshot::ObjectKind::GwPolicy));
    let programmed = |h: &Harness, listener: &str| {
        let g = h.get(&gateway_path("a")).unwrap();
        let ls = g["status"]["listeners"].as_array().unwrap().clone();
        let l = ls.iter().find(|l| l["name"] == listener).unwrap();
        let cs = l["conditions"].as_array().unwrap();
        let c = cs.iter().find(|c| c["type"] == "ResolvedRefs").unwrap();
        (c["status"].clone(), c["reason"].clone())
    };
    assert_eq!(programmed(&h, "extra"), (json!("False"), json!("Pending")));
    assert_eq!(programmed(&h, "l0").0, "True");

    h.api
        .lock()
        .unwrap()
        .objects
        .get_mut(&gateway_path("a"))
        .unwrap()["spec"]["listeners"][0]["tls"]["certificateRefs"][0]["name"] = json!("secret");
    h.api.lock().unwrap().objects.remove(&policy_path("p"));
    h.relist();
    h.ctl.pass().await;
    let now = kinds(&h, &a);
    assert!(!now.contains(&fastwaf_snapshot::ObjectKind::GwPolicy));
    assert!(
        !now.contains(&fastwaf_snapshot::ObjectKind::GwTlsCert),
        "a certificate that is no longer named is not kept"
    );
    assert_eq!(programmed(&h, "l0"), (json!("False"), json!("Pending")));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_gateway_serves_the_listeners_whose_references_are_read() {
    let mut h = Harness::new().await;
    shared_gateway(&h);
    let a = NsName::new("app", "a");
    h.fault(
        Method::GET,
        &secret_path("app", "secret"),
        Fault::Status(403),
    );
    {
        let mut s = h.api.lock().unwrap();
        let g = s.objects.get_mut(&gateway_path("a")).unwrap();
        let mut l = g["spec"]["listeners"][0].clone();
        l["name"] = json!("extra");
        l["hostname"] = json!("extra.example.net");
        l["tls"]["certificateRefs"][0]["name"] = json!("secret");
        g["spec"]["listeners"].as_array_mut().unwrap().push(l);
    }
    h.relist();
    h.ctl.pass().await;
    assert_eq!(h.published(&a), 1);

    h.restart();
    h.relist();
    h.ctl.pass().await;
    assert_eq!(
        h.published(&a),
        0,
        "a new leader does not know what the running proxies serve"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_ca_that_is_no_longer_named_is_not_trusted() {
    let mut h = Harness::new().await;
    let a = h.gateway("a", "2026-01-01T00:00:00Z", &["cert".into()]);
    let ca = |name: &str| format!("/api/v1/namespaces/app/configmaps/{name}");
    h.put(
        &ca("x"),
        json!({
            "apiVersion": "v1", "kind": "ConfigMap",
            "metadata": {"namespace": "app", "name": "x", "uid": "uid-x"},
            "data": {"ca.crt": test_ca("ca.crt")}
        }),
    );
    let trust = |h: &Harness, names: &[&str]| {
        let refs: Vec<Value> = names
            .iter()
            .map(|n| json!({"group": "", "kind": "ConfigMap", "name": n}))
            .collect();
        let mut s = h.api.lock().unwrap();
        let g = s.objects.get_mut(&gateway_path("a")).unwrap();
        g["spec"]["tls"] =
            json!({"frontend": {"default": {"validation": {"caCertificateRefs": refs}}}});
    };
    let cas = |h: &Harness| {
        let gp = &h.ctl.leading.as_ref().unwrap().pushers[&a];
        let m = gp.pusher.published().unwrap();
        let of = |kind| m.objects.iter().filter(|o| o.kind == kind).count();
        (
            of(fastwaf_snapshot::ObjectKind::GwClientCa),
            of(fastwaf_snapshot::ObjectKind::GwTlsCert),
        )
    };
    trust(&h, &["x"]);
    h.settle().await;
    assert_eq!(cas(&h), (1, 1));

    h.fault(Method::GET, &ca("y"), Fault::Status(403));
    trust(&h, &["x", "y"]);
    h.settle().await;
    assert_eq!(cas(&h), (1, 1), "x is still named and stays");
    assert_eq!(h.condition("a", "Accepted").0, "True");

    trust(&h, &["y"]);
    h.settle().await;
    assert_eq!(cas(&h), (0, 0), "the listener is not served");
    assert_eq!(h.condition("a", "Programmed").1, "Pending");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_gateway_keeps_its_snapshot_while_the_waf_part_is_missing() {
    let mut h = Harness::new().await;
    let gateway = NsName::new("app", "web");
    h.put(
        &gateway_path("web"),
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "Gateway",
            "metadata": {"namespace": "app", "name": "web", "uid": "uid-web", "generation": 1, "creationTimestamp": "2026-01-01T00:00:00Z"},
            "spec": {"gatewayClassName": "fastwaf", "listeners": [{"name": "web", "port": 80, "protocol": "HTTP"}]}
        }),
    );
    h.waf.fail(Some("not compiled"));
    h.settle().await;
    assert_eq!(h.published(&gateway), 0);
    assert!(data_plane(&gateway).iter().all(|p| h.get(p).is_none()));
    h.waf.fail(None);
    h.settle().await;
    assert_eq!(h.published(&gateway), 1);
    let deployment = h.get(&data_plane(&gateway)[0]).unwrap();

    let route = "/apis/gateway.networking.k8s.io/v1/namespaces/app/httproutes/shop";
    h.put(
        route,
        json!({
            "apiVersion": "gateway.networking.k8s.io/v1", "kind": "HTTPRoute",
            "metadata": {"namespace": "app", "name": "shop", "generation": 1, "creationTimestamp": "2026-01-01T00:00:00Z"},
            "spec": {"parentRefs": [{"name": "web"}], "rules": [{"backendRefs": [{"name": "echo", "port": 80}]}]}
        }),
    );
    h.waf.fail(Some("not compiled"));
    h.settle().await;
    let pusher = &h.ctl.leading.as_ref().unwrap().pushers[&gateway];
    assert!(pusher.pusher.published().is_some() && pusher.sequence == 1);
    assert_eq!(h.get(&data_plane(&gateway)[0]), Some(deployment));
    let (status, _, message) = h.condition("web", "Programmed");
    assert!(
        status == "False" && message.contains("not compiled"),
        "{message}"
    );
    assert_eq!(
        h.get(route).unwrap()["status"]["parents"][0]["conditions"][0]["status"],
        "True"
    );
    h.waf.fail(None);
    h.settle().await;
    assert_eq!(h.published(&gateway), 2);
}

#[tokio::test]
async fn a_change_of_the_waf_source_plans_again() {
    let waf = TestWaf::default();
    let notify = Arc::new(Notify::new());
    let stop = CancellationToken::new();
    let changes = crate::waf::WafSource::changes(&waf);
    let task = tokio::spawn(follow_waf(changes, Arc::clone(&notify), stop.clone()));
    waf.fail(None);
    tokio::time::timeout(Duration::from_secs(5), notify.notified())
        .await
        .expect("the controller is told");
    stop.cancel();
    task.await.unwrap();
}
