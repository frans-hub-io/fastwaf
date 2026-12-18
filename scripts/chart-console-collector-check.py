#!/usr/bin/env python3
"""Check that a rendered console setup has the decision-stream collector configured.

Usage: chart-console-collector-check.py RENDERED.yaml

Meant for a first install with tls.internal.mode helm, where the data-plane Secret does not
exist in the cluster yet and the chart must take the data-plane CA from the certificate it
generates itself. Asserts that the console configuration carries tls.collector, that the
Deployment mounts the collector certificate and the data-plane CA, that ConfigMap
fastwaf-dataplane-ca in the console namespace holds exactly the ca.crt of Secret
fastwaf-dataplane-tls, that the data plane trusts the console CA, and that the collector
certificate Secret exists. Requires Python 3.9+ and PyYAML.
"""

import base64
import json
import sys

import yaml

CONSOLE_NAMESPACE = "fastwaf-console"


def check(path):
    with open(path, encoding="utf-8") as f:
        docs = [d for d in yaml.safe_load_all(f) if isinstance(d, dict)]
    by = {(d["kind"], d["metadata"].get("namespace", ""), d["metadata"]["name"]): d for d in docs}
    errors = []

    def need(kind, ns, name):
        obj = by.get((kind, ns, name))
        if obj is None:
            errors.append(f"{kind} {ns}/{name} is not rendered")
        return obj

    deploy = need("Deployment", CONSOLE_NAMESPACE, "fastwaf-console")
    if deploy is not None:
        spec = deploy["spec"]["template"]["spec"]
        volumes = {v["name"]: v for v in spec.get("volumes") or []}
        for vol in ("collector-tls", "dataplane-ca"):
            if vol not in volumes:
                errors.append(f"console Deployment has no {vol} volume")
        mounts = {m["name"] for c in spec["containers"] for m in c.get("volumeMounts") or []}
        for vol in ("collector-tls", "dataplane-ca"):
            if vol not in mounts:
                errors.append(f"console container does not mount {vol}")
        if (volumes.get("collector-tls", {}).get("secret") or {}).get("secretName") != "fastwaf-console-collector-tls":
            errors.append("collector-tls does not come from Secret fastwaf-console-collector-tls")
        if (volumes.get("dataplane-ca", {}).get("configMap") or {}).get("name") != "fastwaf-dataplane-ca":
            errors.append("dataplane-ca does not come from ConfigMap fastwaf-dataplane-ca")
    config = need("ConfigMap", CONSOLE_NAMESPACE, "fastwaf-console-config")
    if config is not None:
        cfg = json.loads(next(iter(config["data"].values())))
        collector = (cfg.get("tls") or {}).get("collector")
        expected = {
            "certFile": "/etc/fastwaf/console-tls/tls.crt",
            "keyFile": "/etc/fastwaf/console-tls/tls.key",
            "dataPlaneCaFile": "/etc/fastwaf/dataplane-ca/ca.crt",
        }
        if collector != expected:
            errors.append(f"console config tls.collector is {collector!r}, want {expected!r}")
    secret = need("Secret", "fastwaf-system", "fastwaf-dataplane-tls")
    ca = need("ConfigMap", CONSOLE_NAMESPACE, "fastwaf-dataplane-ca")
    if secret is not None and ca is not None:
        want = base64.b64decode(secret["data"]["ca.crt"]).decode().strip()
        got = (ca.get("data") or {}).get("ca.crt", "").strip()
        if not got or got != want:
            errors.append("ConfigMap fastwaf-dataplane-ca does not hold the ca.crt of Secret fastwaf-dataplane-tls")
    need("Secret", CONSOLE_NAMESPACE, "fastwaf-console-collector-tls")
    need("ConfigMap", "fastwaf-system", "fastwaf-console-ca")
    return errors


def main(argv):
    if len(argv) != 2:
        sys.exit(__doc__)
    errors = check(argv[1])
    print(f"{argv[1]}: {'ok' if not errors else 'FAIL'}")
    for e in errors:
        print(f"  {e}")
    sys.exit(1 if errors else 0)


if __name__ == "__main__":
    main(sys.argv)
