//! End to end without a container runtime: `fastwaf gateway controller` (both controllers in one
//! process) against a local etcd and kube-apiserver, and `fastwaf gateway proxy` started with
//! what the controller created for the Gateway. The test plays the kubelet: it creates the Pod.
//!
//! Gated: runs only when `FASTWAF_ENVTEST_DIR` (etcd, kube-apiserver, kubectl) and
//! `FASTWAF_GATEWAY_API_CRDS` (the Gateway API standard-install YAML) are set.

#![allow(missing_docs)]

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, TcpListener, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{Value, json};

const NS: &str = "fastwaf-system";
const GW: &str = "gateway.networking.k8s.io/v1";
const ATTACK: &str = "/orders?id=1%27%20OR%20%271%27%3D%271";

struct Process(Child);

impl Drop for Process {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn spawn(cmd: &mut Command, log: &Path) -> Process {
    let log = std::fs::File::create(log).unwrap();
    Process(
        cmd.stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap(),
    )
}

fn free_port() -> u16 {
    let l = TcpListener::bind("0.0.0.0:0").unwrap();
    l.local_addr().unwrap().port()
}

/// The address of this host on its default route. There is no kube-proxy, so the backend's
/// Service gets this address as its cluster IP.
fn host_ip() -> IpAddr {
    let s = UdpSocket::bind("0.0.0.0:0").unwrap();
    s.connect("198.51.100.1:9").unwrap();
    s.local_addr().unwrap().ip()
}

fn eventually<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
    let deadline = Instant::now() + Duration::from_secs(90);
    loop {
        if let Some(v) = f() {
            return v;
        }
        assert!(Instant::now() < deadline, "timed out waiting for {what}");
        std::thread::sleep(Duration::from_millis(250));
    }
}

fn openssl(dir: &Path, args: &[&str]) {
    let out = Command::new("openssl")
        .args(args)
        .current_dir(dir)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "openssl {args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
}

struct Kube {
    kubectl: PathBuf,
    config: PathBuf,
}

impl Kube {
    fn run(&self, args: &[&str], stdin: Option<&str>) -> Result<String, String> {
        let mut child = Command::new(&self.kubectl)
            .arg("--kubeconfig")
            .arg(&self.config)
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut input = child.stdin.take().unwrap();
        let text = stdin.unwrap_or_default().to_owned();
        let writer = std::thread::spawn(move || input.write_all(text.as_bytes()));
        let out = child.wait_with_output().unwrap();
        let _ = writer.join();
        if out.status.success() {
            Ok(String::from_utf8(out.stdout).unwrap())
        } else {
            Err(String::from_utf8_lossy(&out.stderr).into_owned())
        }
    }

    fn apply(&self, obj: &Value) {
        let args = ["apply", "--server-side", "--force-conflicts", "-f", "-"];
        self.run(&args, Some(&obj.to_string()))
            .unwrap_or_else(|e| panic!("apply {obj}: {e}"));
    }

    fn get(&self, args: &[&str]) -> Option<Value> {
        let mut all = vec!["get", "-o", "json"];
        all.extend_from_slice(args);
        serde_json::from_str(&self.run(&all, None).ok()?).ok()
    }
}

struct Server {
    _etcd: Process,
    _apiserver: Process,
    kube: Kube,
}

fn start_api_server(bin: &Path, dir: &Path, services: &str) -> Server {
    openssl(dir, &["genrsa", "-out", "sa.key", "2048"]);
    openssl(dir, &["rsa", "-pubout", "-in", "sa.key", "-out", "sa.pub"]);
    std::fs::write(
        dir.join("tokens.csv"),
        "envtest,admin,admin,system:masters\n",
    )
    .unwrap();
    let (client, peer, secure) = (free_port(), free_port(), free_port());
    let etcd = spawn(
        Command::new(bin.join("etcd")).args([
            format!("--data-dir={}", dir.join("etcd").display()),
            "--name=default".to_owned(),
            format!("--listen-client-urls=http://127.0.0.1:{client}"),
            format!("--advertise-client-urls=http://127.0.0.1:{client}"),
            format!("--listen-peer-urls=http://127.0.0.1:{peer}"),
            format!("--initial-advertise-peer-urls=http://127.0.0.1:{peer}"),
            format!("--initial-cluster=default=http://127.0.0.1:{peer}"),
        ]),
        &dir.join("etcd.log"),
    );
    let file = |n: &str| dir.join(n).display().to_string();
    let apiserver = spawn(
        Command::new(bin.join("kube-apiserver")).args([
            format!("--etcd-servers=http://127.0.0.1:{client}"),
            format!("--cert-dir={}", file("certs")),
            format!("--secure-port={secure}"),
            "--bind-address=127.0.0.1".to_owned(),
            "--advertise-address=127.0.0.1".to_owned(),
            format!("--service-cluster-ip-range={services}"),
            "--service-account-issuer=https://kubernetes.default.svc".to_owned(),
            "--authorization-mode=RBAC".to_owned(),
            "--endpoint-reconciler-type=none".to_owned(),
            "--disable-admission-plugins=ServiceAccount".to_owned(),
            format!("--service-account-key-file={}", file("sa.pub")),
            format!("--service-account-signing-key-file={}", file("sa.key")),
            format!("--token-auth-file={}", file("tokens.csv")),
        ]),
        &dir.join("apiserver.log"),
    );
    let config = dir.join("kubeconfig");
    let text = json!({
        "apiVersion": "v1", "kind": "Config", "current-context": "e",
        "clusters": [{"name": "e", "cluster": {
            "server": format!("https://127.0.0.1:{secure}"),
            "certificate-authority": file("certs/apiserver.crt")}}],
        "users": [{"name": "e", "user": {"token": "envtest"}}],
        "contexts": [{"name": "e", "context": {"cluster": "e", "user": "e"}}],
    });
    std::fs::write(&config, text.to_string()).unwrap();
    let kube = Kube {
        kubectl: bin.join("kubectl"),
        config,
    };
    eventually("the API server", || {
        kube.run(&["get", "--raw", "/readyz"], None).ok()?;
        kube.get(&["namespaces", "default"])
    });
    Server {
        _etcd: etcd,
        _apiserver: apiserver,
        kube,
    }
}

/// The CA of the proxies' certificates and the controller's client certificate from it.
fn gateway_certificates(dir: &Path) {
    let ec = [
        "ecparam",
        "-name",
        "prime256v1",
        "-genkey",
        "-noout",
        "-out",
    ];
    for key in ["ca.key", "tls.key"] {
        openssl(dir, &[&ec[..], &[key]].concat());
    }
    let ca = [
        "req", "-x509", "-new", "-key", "ca.key", "-days", "2", "-out", "ca.crt",
    ];
    let extensions = [
        "-subj",
        "/CN=gateway CA",
        "-addext",
        "basicConstraints=critical,CA:TRUE",
        "-addext",
        "keyUsage=critical,keyCertSign,cRLSign",
    ];
    openssl(dir, &[&ca[..], &extensions[..]].concat());
    let csr = ["req", "-new", "-key", "tls.key", "-out", "tls.csr"];
    openssl(dir, &[&csr[..], &["-subj", "/CN=controller"]].concat());
    std::fs::write(
        dir.join("ext"),
        format!(
            "subjectAltName=DNS:fastwaf-gateway-controller.{NS}.svc\nextendedKeyUsage=clientAuth\n"
        ),
    )
    .unwrap();
    openssl(
        dir,
        &[
            "x509",
            "-req",
            "-in",
            "tls.csr",
            "-CA",
            "ca.crt",
            "-CAkey",
            "ca.key",
            "-CAcreateserial",
            "-days",
            "2",
            "-extfile",
            "ext",
            "-out",
            "tls.crt",
        ],
    );
}

/// Answers every request with 200 and the request line.
fn backend() -> u16 {
    let l = TcpListener::bind("0.0.0.0:0").unwrap();
    let port = l.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { continue };
            std::thread::spawn(move || {
                let mut head = Vec::new();
                let mut b = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut b) {
                        Ok(n) if n > 0 => head.extend_from_slice(&b[..n]),
                        _ => return,
                    }
                }
                let line = String::from_utf8_lossy(&head);
                let line = line.lines().next().unwrap_or_default();
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{line}",
                    line.len()
                );
            });
        }
    });
    port
}

/// The status of `GET path`, or `None` while nobody answers.
fn status(port: u16, path: &str) -> Option<u16> {
    let mut s = TcpStream::connect(("127.0.0.1", port)).ok()?;
    s.set_read_timeout(Some(Duration::from_secs(10))).ok()?;
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: shop.example.com\r\nConnection: close\r\n\r\n"
    )
    .ok()?;
    let mut out = String::new();
    s.read_to_string(&mut out).ok()?;
    let code = out.split(' ').nth(1)?.parse().ok();
    if code == Some(200) || code == Some(403) {
        return code;
    }
    eprintln!("GET {path}: {out}");
    code
}

fn base64(text: &str) -> Vec<u8> {
    let mut child = Command::new("openssl")
        .args(["base64", "-d", "-A"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(text.as_bytes())
        .unwrap();
    child.wait_with_output().unwrap().stdout
}

fn route(rules: Value) -> Value {
    json!({
        "apiVersion": GW, "kind": "HTTPRoute",
        "metadata": {"namespace": "shop", "name": "orders"},
        "spec": {
            "parentRefs": [{"name": "public"}],
            "hostnames": ["shop.example.com"],
            "rules": rules
        }
    })
}

fn policy(name: &str, target: Value, mode: &str) -> Value {
    json!({
        "apiVersion": "fastwaf.franshub.io/v1alpha1", "kind": "FastWafPolicy",
        "metadata": {"namespace": "shop", "name": name},
        "spec": {"targetRefs": [target], "defaults": {"mode": mode}}
    })
}

fn programmed(kube: &Kube, name: &str) -> Option<String> {
    let p = kube.get(&["fastwafpolicies", "-n", "shop", name])?;
    let c = p["status"]["ancestors"][0]["conditions"]
        .as_array()?
        .iter()
        .find(|c| {
            c["type"]
                .as_str()
                .is_some_and(|t| t.ends_with("Programmed"))
        })?
        .clone();
    (c["status"] == "True").then(|| c["message"].as_str().unwrap_or_default().to_owned())
}

#[test]
fn a_gateway_serves_its_routes_with_their_policies() {
    let (Some(bin), Some(gateway_api)) = (
        std::env::var_os("FASTWAF_ENVTEST_DIR"),
        std::env::var_os("FASTWAF_GATEWAY_API_CRDS"),
    ) else {
        eprintln!("FASTWAF_ENVTEST_DIR or FASTWAF_GATEWAY_API_CRDS not set; skipping");
        return;
    };
    let dir = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("e2e-gateway-http");
    let _ = std::fs::remove_dir_all(&dir);
    for d in ["", "certs", "gateway-tls", "proxy"] {
        std::fs::create_dir_all(dir.join(d)).unwrap();
    }
    let ip = host_ip();
    let server = start_api_server(Path::new(&bin), &dir, &format!("{ip}/16"));
    let kube = &server.kube;
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    for crds in [PathBuf::from(gateway_api), root.join("deploy/crds")] {
        let path = crds.display().to_string();
        kube.run(&["apply", "--server-side", "-f", &path], None)
            .unwrap();
    }
    kube.run(
        &["wait", "--for=condition=Established", "crd", "--all"],
        None,
    )
    .unwrap();
    for ns in [NS, "shop"] {
        kube.apply(
            &json!({"apiVersion": "v1", "kind": "Namespace", "metadata": {
            "name": ns, "labels": {"fastwaf.franshub.io/gateway-class": "fastwaf"}}}),
        );
    }

    let (port, backend_port) = (free_port(), backend());
    kube.apply(
        &json!({"apiVersion": GW, "kind": "GatewayClass", "metadata": {"name": "fastwaf"},
        "spec": {"controllerName": "fastwaf.franshub.io/gateway"}}),
    );
    kube.apply(&json!({"apiVersion": GW, "kind": "Gateway",
        "metadata": {"namespace": "shop", "name": "public"},
        "spec": {"gatewayClassName": "fastwaf",
                 "listeners": [{"name": "http", "port": port, "protocol": "HTTP"}]}}));
    kube.apply(&json!({"apiVersion": "v1", "kind": "Service",
        "metadata": {"namespace": "shop", "name": "orders"},
        "spec": {"selector": {"app": "orders"}, "clusterIP": ip.to_string(),
                 "ports": [{"name": "http", "port": backend_port}]}}));
    kube.apply(
        &json!({"apiVersion": "discovery.k8s.io/v1", "kind": "EndpointSlice",
        "metadata": {"namespace": "shop", "name": "orders-1", "labels": {
            "kubernetes.io/service-name": "orders",
            "endpointslice.kubernetes.io/managed-by": "endpointslice-controller.k8s.io"}},
        "addressType": "IPv4",
        "ports": [{"name": "http", "port": backend_port, "protocol": "TCP"}],
        "endpoints": [{"addresses": [ip.to_string()], "conditions": {"ready": true},
                       "targetRef": {"kind": "Pod", "namespace": "shop", "name": "orders-1", "uid": "1"}}]}),
    );
    let to = json!([{"name": "orders", "port": backend_port}]);
    kube.apply(&route(json!([{"name": "all", "backendRefs": to}])));

    let tls = dir.join("gateway-tls");
    gateway_certificates(&tls);
    let certs = root.join("crates/fastwaf-snapshot/tests/certs");
    let (admin, gateway_admin) = (free_port(), free_port());
    let config = dir.join("controller.json");
    std::fs::write(
        &config,
        json!({
            "listen": {"admin": format!("127.0.0.1:{admin}")},
            "tls": {"snapshot": {
                "certFile": certs.join("controller.crt"),
                "keyFile": certs.join("controller.key"),
                "caFile": certs.join("ca.crt")}}
        })
        .to_string(),
    )
    .unwrap();
    let fastwaf = env!("CARGO_BIN_EXE_fastwaf");
    let _controller = spawn(
        Command::new(fastwaf)
            .args(["gateway", "controller", "--gateway-namespace=shop"])
            .args(["--replicas=1", "--service-type=ClusterIP"])
            .arg(format!("--admin=127.0.0.1:{gateway_admin}"))
            .arg("--snapshot-cert")
            .arg(tls.join("tls.crt"))
            .arg("--snapshot-key")
            .arg(tls.join("tls.key"))
            .arg("--snapshot-ca")
            .arg(tls.join("ca.crt"))
            .env("KUBECONFIG", &kube.config)
            .env("FASTWAF_CONFIG", &config)
            .env("FASTWAF_GATEWAY_PROXY_IMAGE", "example.com/fastwaf:e2e")
            .env("FASTWAF_GATEWAY_CA_CERT", tls.join("ca.crt"))
            .env("FASTWAF_GATEWAY_CA_KEY", tls.join("ca.key"))
            .env("POD_NAMESPACE", NS)
            .env("POD_NAME", "controller-0"),
        &dir.join("controller.log"),
    );

    let deployment = eventually("the proxy Deployment", || {
        let list = kube.get(&["deployments", "-n", NS])?;
        list["items"].get(0).cloned()
    });
    let template = &deployment["spec"]["template"];
    let secret = eventually("the proxy certificate", || {
        let name = template["spec"]["volumes"][0]["secret"]["secretName"].as_str()?;
        kube.get(&["secrets", "-n", NS, name])
    });
    for (file, data) in secret["data"].as_object().unwrap() {
        let bytes = base64(data.as_str().unwrap());
        std::fs::write(dir.join("proxy").join(file), bytes).unwrap();
    }
    let env = |name: &str| {
        let list = template["spec"]["containers"][0]["env"].as_array().unwrap();
        let v = list.iter().find(|e| e["name"] == name).unwrap();
        v["value"].as_str().unwrap().to_owned()
    };
    let _proxy = spawn(
        Command::new(fastwaf)
            .args(["gateway", "proxy", "--memory-limit-bytes=536870912"])
            .arg(format!("--admin-listen=127.0.0.1:{}", free_port()))
            .arg("--snapshot-cert")
            .arg(dir.join("proxy/tls.crt"))
            .arg("--snapshot-key")
            .arg(dir.join("proxy/tls.key"))
            .arg("--snapshot-ca")
            .arg(dir.join("proxy/ca.crt"))
            .envs(
                [
                    "FASTWAF_CONTROLLER_SAN",
                    "FASTWAF_GATEWAY_NAMESPACE",
                    "FASTWAF_GATEWAY_NAME",
                    "FASTWAF_GATEWAY_UID",
                ]
                .map(|n| (n, env(n))),
            )
            .env("POD_NAME", "proxy-0"),
        &dir.join("proxy.log"),
    );
    kube.apply(&json!({"apiVersion": "v1", "kind": "Pod",
        "metadata": {"namespace": NS, "name": "proxy-0", "labels": template["metadata"]["labels"]},
        "spec": {"containers": [{"name": "proxy", "image": "example.com/fastwaf:e2e"}]}}));
    let ready = json!({"status": {
        "phase": "Running", "podIP": ip.to_string(), "podIPs": [{"ip": ip.to_string()}],
        "conditions": [{"type": "Ready", "status": "True"}]}});
    let args = ["patch", "pod", "proxy-0", "-n", NS, "--subresource=status"];
    kube.run(
        &[&args[..], &["--type=merge", "-p", &ready.to_string()]].concat(),
        None,
    )
    .unwrap();

    eventually("the route to be served", || {
        (status(port, "/orders?id=1")? == 200).then_some(())
    });

    let gateway =
        json!({"group": "gateway.networking.k8s.io", "kind": "Gateway", "name": "public"});
    kube.apply(&policy("edge", gateway.clone(), "enforce-known"));
    eventually("the Gateway policy to block", || {
        (status(port, ATTACK)? == 403).then_some(())
    });
    assert_eq!(status(port, "/orders?id=1"), Some(200));
    let message = eventually("the policy to be reported", || programmed(kube, "edge"));
    assert!(message.contains("1/1 gateway proxies"), "{message}");

    kube.apply(&policy("edge", gateway, "monitor"));
    let rule = json!({"group": "gateway.networking.k8s.io", "kind": "HTTPRoute",
        "name": "orders", "sectionName": "strict"});
    kube.apply(&policy("strict", rule, "enforce-known"));
    kube.apply(&route(json!([
        {"name": "strict", "backendRefs": to,
         "matches": [{"path": {"type": "PathPrefix", "value": "/strict"}}]},
        {"name": "all", "backendRefs": to}
    ])));
    let strict = ATTACK.replace("/orders", "/strict");
    eventually("each rule to have its own policy", || {
        (status(port, &strict)? == 403 && status(port, ATTACK)? == 200).then_some(())
    });
    eventually("the rule policy to be reported", || {
        programmed(kube, "strict")
    });
}
