#!/usr/bin/env python3
"""Checks that a chart with a console, SIEM export and shared rate limits gives the proxies of
FastWAF Gateways the same plugin settings, Secrets and network rules as the shared data plane."""

import json
import sys

import yaml


def check(path):
    docs = [d for d in yaml.safe_load_all(open(path, encoding="utf-8")) if d]

    def get(kind, name):
        found = [d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name]
        assert found, f"{kind} {name} is missing"
        return found[0]

    controller = get("Deployment", "fastwaf-controller")
    env = {
        e["name"]: e.get("value")
        for c in controller["spec"]["template"]["spec"]["containers"]
        for e in c.get("env", [])
    }
    waf = json.loads(env["FASTWAF_GATEWAY_PROXY_WAF"])
    config = json.loads(get("ConfigMap", "fastwaf-gateway-proxy-config")["data"]["dataplane.yaml"])
    plugins = config["plugins"]
    assert {"decision-stream", "siem", "valkey"} <= set(plugins), sorted(plugins)
    assert config["tls"]["gateway"] == {"enabled": False}
    volumes = {v["name"] for v in waf["volumes"]}
    mounts = {m["name"]: m["mountPath"] for m in waf["volumeMounts"]}
    assert volumes == set(mounts), (volumes, mounts)
    assert waf["configFile"].startswith(mounts["config"] + "/")

    def files(value):
        if isinstance(value, dict):
            for k, v in value.items():
                if k.endswith("File") and isinstance(v, str):
                    yield v
                else:
                    yield from files(v)
        elif isinstance(value, list):
            for v in value:
                yield from files(v)

    wanted = list(files(plugins)) + [config["tls"]["snapshot"]["console"]["caFile"]]
    for f in wanted:
        assert any(f.startswith(m + "/") for m in mounts.values()), f"{f} is not mounted"
    dataplane = [
        c
        for d in docs
        if d["kind"] == "Deployment" and d["metadata"]["name"] == "fastwaf-dataplane"
        for c in d["spec"]["template"]["spec"]["containers"]
    ]
    otel = [e for e in waf.get("env", []) if e["name"].startswith("OTEL_")]
    assert otel, "no OTLP settings"
    for c in dataplane:
        assert otel == [e for e in c["env"] if e["name"].startswith("OTEL_")], otel
    for e in otel:
        if "/etc/" in e.get("value", ""):
            assert any(e["value"].startswith(m + "/") for m in mounts.values()), e
    ports = {p["port"] for rule in waf["egress"] for p in rule["ports"]}
    assert {53, 6379, 6514} <= ports, ports
    assert waf["callers"][0]["podSelector"]["matchLabels"]["app.kubernetes.io/component"] == "console"

    limits = json.loads(get("ConfigMap", "fastwaf-controller-config")["data"]["controller.yaml"])
    limits = limits["dataPlane"]["distributedRateLimits"]
    shared = any(d["kind"] == "Deployment" and d["metadata"]["name"] == "fastwaf-dataplane" for d in docs)
    assert limits == {"sharedDataPlane": shared, "gatewayProxies": True}, limits

    console = next(
        json.loads(v)
        for d in docs
        if d["kind"] == "ConfigMap"
        for v in d["data"].values()
        if "gatewayProxies" in v and "podSelector" in v and "sanBase" in v
    )
    proxies = console["dataPlane"]["gatewayProxies"]
    assert proxies["sanBase"] == env["FASTWAF_GATEWAY_PROXY_SAN"]
    ca = get("ConfigMap", "fastwaf-dataplane-ca")["data"]
    assert ca["gateway-ca.crt"].startswith("-----BEGIN CERTIFICATE-----")
    if not shared:
        assert ca["ca.crt"] == ca["gateway-ca.crt"]


for file in sys.argv[1:]:
    check(file)
print("gateway plugins ok: settings, Secrets, egress, console identity")
