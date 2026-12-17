#!/usr/bin/env python3
"""Check rendered FastWAF chart manifests for gateway -> data plane mTLS (tls.gateway).

Usage:
  chart-gateway-tls-check.py RENDERED.yaml off
  chart-gateway-tls-check.py RENDERED.yaml on --mode helm|certManager|existingSecret
      [--client-namespaces a,b] [--backend yes|no] [--client-auth required|optional|none]
      [--listeners grpc,http] [--existing NAME] [--issuer KIND/NAME] [--own-ca] [--istio-mode MODE]
  chart-gateway-tls-check.py --same-kind KIND RENDERED.yaml...

`off` checks that no gateway TLS object, mount or config is rendered. `on` checks the data-plane
and controller configuration, the data-plane mount, the Secrets or Certificates of the mode, the
Envoy Gateway Backend and, in Helm mode, the certificate chains (needs the openssl binary).
`--same-kind` checks that the objects of that kind are identical in every file.

Requires Python 3.9+ and PyYAML.
"""

import argparse
import base64
import json
import re
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

NS = "fastwaf-system"
SVC = "fastwaf-dataplane"
SERVER_SECRET = "fastwaf-dataplane-gateway-tls"
CLIENT_SECRET = "fastwaf-gateway-client"
errors = []


def check(cond, message):
    if not cond:
        errors.append(message)


def load(path):
    with open(path, encoding="utf-8") as f:
        return [d for d in yaml.safe_load_all(f) if d]


def find(docs, kind, name=None, namespace=None):
    return [
        d for d in docs
        if d["kind"] == kind
        and (name is None or d["metadata"]["name"] == name)
        and (namespace is None or d["metadata"].get("namespace") == namespace)
    ]


def configs(docs):
    dp = json.loads(find(docs, "ConfigMap", f"{SVC}-config")[0]["data"]["dataplane.yaml"])
    ctl = json.loads(find(docs, "ConfigMap", "fastwaf-controller-config")[0]["data"]["controller.yaml"])
    return dp, ctl


def dataplane_pod(docs):
    return find(docs, "Deployment", SVC)[0]["spec"]["template"]["spec"]


def openssl(*args, stdin=None):
    return subprocess.run(["openssl", *args], input=stdin, capture_output=True, text=True, check=False)


def pem(secret, key):
    return base64.b64decode(secret["data"][key]).decode()


def check_off(docs):
    dp, ctl = configs(docs)
    check(dp["tls"]["gateway"] == {"enabled": False}, f"data-plane tls.gateway is {dp['tls']['gateway']}")
    check("tls" not in ctl["dataPlane"], "controller dataPlane.tls is rendered")
    pod = dataplane_pod(docs)
    check(all(v["name"] != "gateway-tls" for v in pod["volumes"]), "gateway-tls volume is rendered")
    for d in docs:
        name = d["metadata"]["name"]
        check("gateway" not in name or d["kind"] in ("ConfigMap",), f"{d['kind']}/{name} is gateway TLS related")
    check(not find(docs, "Backend"), "Backend is rendered")


def check_on(docs, a):
    dp, ctl = configs(docs)
    listeners = a.listeners.split(",")
    gw = dp["tls"]["gateway"]
    check(gw.get("enabled") is True, "data-plane tls.gateway.enabled is not true")
    check(gw.get("certFile") == "/etc/fastwaf/gateway-tls/tls.crt", f"certFile {gw.get('certFile')}")
    check(gw.get("keyFile") == "/etc/fastwaf/gateway-tls/tls.key", f"keyFile {gw.get('keyFile')}")
    check(gw.get("listeners") == listeners, f"listeners {gw.get('listeners')}")
    if a.client_auth == "none":
        check("clientCaFile" not in gw and "clientAuth" not in gw, f"client CA configured with clientAuth none: {gw}")
    else:
        check(gw.get("clientCaFile") == "/etc/fastwaf/gateway-tls/ca.crt", f"clientCaFile {gw.get('clientCaFile')}")
        check(gw.get("clientAuth") == a.client_auth, f"clientAuth {gw.get('clientAuth')}")
        if a.mode == "existingSecret":
            check("clientSans" not in gw, f"clientSans set for an existing Secret: {gw.get('clientSans')}")
        else:
            check(gw.get("clientSans") == [CLIENT_SECRET], f"clientSans {gw.get('clientSans')}")
    check("snapshot" in dp["tls"], "internal snapshot TLS lost")

    server_secret = a.existing or SERVER_SECRET
    tls = ctl["dataPlane"].get("tls", {})
    istio_mode = a.istio_mode or "mutual"
    want = {
        "enabled": True,
        "serverName": f"{SVC}.{NS}.svc",
        "caSecret": server_secret,
        "clientSecret": CLIENT_SECRET,
        "clientCertificate": a.client_auth != "none",
        "envoyGatewayBackend": SVC if a.backend == "yes" else "",
        "istioMode": istio_mode,
    }
    check(tls == want, f"controller dataPlane.tls {tls} != {want}")
    check(ctl["dataPlane"].get("service") == SVC, "controller dataPlane.service changed")

    pod = dataplane_pod(docs)
    vols = {v["name"]: v for v in pod["volumes"]}
    check("gateway-tls" in vols and vols["gateway-tls"]["secret"]["secretName"] == server_secret,
          f"gateway-tls volume {vols.get('gateway-tls')}")
    mounts = {m["name"]: m for m in pod["containers"][0]["volumeMounts"]}
    check(mounts.get("gateway-tls", {}).get("mountPath") == "/etc/fastwaf/gateway-tls"
          and mounts["gateway-tls"].get("readOnly") is True, f"gateway-tls mount {mounts.get('gateway-tls')}")

    namespaces = a.client_namespaces.split(",") if a.client_namespaces else []
    backends = find(docs, "Backend")
    if a.backend == "yes":
        check(len(backends) == 1, f"{len(backends)} Backend objects")
        if backends:
            b = backends[0]
            spec = b["spec"]
            check(b["apiVersion"] == "gateway.envoyproxy.io/v1alpha1" and b["metadata"]["name"] == SVC
                  and b["metadata"]["namespace"] == NS, "Backend identity")
            check(spec["type"] == "KubernetesService" and spec["kubernetesService"] == {"name": SVC, "port": 9002},
                  f"Backend service {spec}")
            t = spec["tls"]
            check(t["caCertificateRefs"] == [{"group": "", "kind": "Secret", "name": server_secret}], "Backend CA ref")
            check(t["sni"] == f"{SVC}.{NS}.svc", "Backend sni")
            check(t["alpnProtocols"] == ["h2"], "Backend alpn")
            if a.client_auth == "none":
                check("clientCertificateRef" not in t, "Backend presents a client certificate with clientAuth none")
            else:
                check(t["clientCertificateRef"] == {"name": CLIENT_SECRET}, "Backend clientCertificateRef")
    else:
        check(not backends, "Backend rendered but not expected")

    secrets = find(docs, "Secret")
    certs = find(docs, "Certificate")
    gateway_secrets = [s for s in secrets if s["metadata"]["name"] in (SERVER_SECRET, CLIENT_SECRET, "fastwaf-gateway-ca")]
    gateway_certs = [c for c in certs if c["spec"]["secretName"] in (SERVER_SECRET, CLIENT_SECRET, "fastwaf-gateway-ca")]
    dns = [SVC, f"{SVC}.{NS}", f"{SVC}.{NS}.svc", f"{SVC}.{NS}.svc.cluster.local"]

    if a.mode == "existingSecret":
        check(not gateway_secrets and not gateway_certs, "chart renders gateway Secrets in existingSecret mode")
    elif a.mode == "certManager":
        check(not gateway_secrets, "Secrets rendered in certManager mode")
        server = [c for c in gateway_certs if c["spec"]["secretName"] == SERVER_SECRET]
        check(len(server) == 1, "server Certificate")
        if server:
            spec = server[0]["spec"]
            check(spec["dnsNames"] == dns, f"server dnsNames {spec['dnsNames']}")
            check(spec["usages"] == ["digital signature", "server auth"], f"server usages {spec['usages']}")
        clients = {c["metadata"]["namespace"]: c for c in gateway_certs if c["spec"]["secretName"] == CLIENT_SECRET}
        check(sorted(clients) == sorted(namespaces), f"client Certificate namespaces {sorted(clients)}")
        for ns, c in clients.items():
            check(c["spec"]["usages"] == ["digital signature", "client auth"], f"client usages in {ns}")
        issuers = {(c["spec"]["issuerRef"]["kind"], c["spec"]["issuerRef"]["name"]) for c in server + list(clients.values())}
        if a.own_ca:
            check(issuers == {("Issuer", "fastwaf-gateway-ca")}, f"issuers {issuers}")
            check(find(docs, "Issuer", "fastwaf-gateway-ca", NS) and find(docs, "Issuer", "fastwaf-gateway-selfsigned", NS),
                  "chart-owned gateway Issuers missing")
            ca = [c for c in certs if c["metadata"]["name"] == "fastwaf-gateway-ca"]
            check(len(ca) == 1 and ca[0]["spec"]["isCA"] is True, "gateway CA Certificate")
        else:
            kind, name = a.issuer.split("/")
            check(issuers == {(kind, name)}, f"issuers {issuers}")
            check(not find(docs, "Issuer", "fastwaf-gateway-ca"), "own gateway CA rendered with an issuerRef")
    elif a.mode == "helm":
        check(not gateway_certs, "Certificates rendered in helm mode")
        ca_secret = [s for s in secrets if s["metadata"]["name"] == "fastwaf-gateway-ca"]
        check(len(ca_secret) == 1 and ca_secret[0]["metadata"]["namespace"] == NS, "gateway CA Secret")
        server = [s for s in secrets if s["metadata"]["name"] == SERVER_SECRET]
        check(len(server) == 1 and server[0]["metadata"]["namespace"] == NS, "server Secret")
        clients = {s["metadata"]["namespace"]: s for s in secrets if s["metadata"]["name"] == CLIENT_SECRET}
        check(sorted(clients) == sorted(namespaces), f"client Secret namespaces {sorted(clients)}")
        for s in server + list(clients.values()):
            check(s["type"] == "kubernetes.io/tls" and set(s["data"]) == {"tls.crt", "tls.key", "ca.crt"},
                  f"{s['metadata']['namespace']}/{s['metadata']['name']} keys {sorted(s['data'])}")
            check("fastwaf.franshub.io/not-after" in s["metadata"]["annotations"], "not-after annotation")
        if len(ca_secret) == 1 and len(server) == 1:
            ca_pem = pem(ca_secret[0], "tls.crt")
            check(set(ca_secret[0]["data"]) == {"tls.crt", "tls.key"}, "gateway CA Secret keys")
            with tempfile.TemporaryDirectory() as tmp:
                tmp = Path(tmp)
                (tmp / "ca.pem").write_text(ca_pem)
                for s in server + list(clients.values()):
                    label = f"{s['metadata']['namespace']}/{s['metadata']['name']}"
                    check(pem(s, "ca.crt") == ca_pem, f"{label} ca.crt is not the gateway CA")
                    crt = tmp / "leaf.pem"
                    crt.write_text(pem(s, "tls.crt"))
                    is_server = s["metadata"]["name"] == SERVER_SECRET
                    purpose = "sslserver" if is_server else "sslclient"
                    r = openssl("verify", "-purpose", purpose, "-CAfile", str(tmp / "ca.pem"), str(crt))
                    check(r.returncode == 0 and "OK" in r.stdout, f"{label} does not verify: {r.stdout}{r.stderr}")
                    san = openssl("x509", "-noout", "-ext", "subjectAltName", "-in", str(crt)).stdout
                    names = sorted(re.findall(r"DNS:([^,\s]+)", san))
                    want_names = sorted(dns) if is_server else ["fastwaf-gateway-client"]
                    check(names == want_names, f"{label} SANs {names}")
    return


def same_kind(kind, files):
    first = None
    for f in files:
        objs = sorted(json.dumps(d, sort_keys=True) for d in load(f) if d["kind"] == kind)
        check(bool(objs), f"{f}: no {kind}")
        if first is None:
            first = objs
        else:
            check(objs == first, f"{f}: {kind} objects differ from {files[0]}")


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--same-kind":
        same_kind(sys.argv[2], sys.argv[3:])
    else:
        p = argparse.ArgumentParser()
        p.add_argument("file")
        p.add_argument("state", choices=["off", "on"])
        p.add_argument("--mode", choices=["helm", "certManager", "existingSecret"])
        p.add_argument("--client-namespaces", default="")
        p.add_argument("--backend", choices=["yes", "no"], default="no")
        p.add_argument("--client-auth", choices=["required", "optional", "none"], default="required")
        p.add_argument("--listeners", default="grpc,http")
        p.add_argument("--existing", default="")
        p.add_argument("--issuer", default="")
        p.add_argument("--own-ca", action="store_true")
        p.add_argument("--istio-mode", default="")
        a = p.parse_args()
        docs = load(a.file)
        if a.state == "off":
            check_off(docs)
        else:
            check_on(docs, a)
    if errors:
        for e in errors:
            print(f"gateway-tls: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
