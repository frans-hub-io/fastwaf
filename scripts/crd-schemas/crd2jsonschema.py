#!/usr/bin/env python3
"""Convert CustomResourceDefinitions into kubeconform JSON schemas.

Usage:
  crd2jsonschema.py fetch DIR           download the pinned CRD sources into the empty DIR and
                                        check their SHA-256
  crd2jsonschema.py convert OUT FILE... write OUT/<group>/<kind>_<version>.json for every
                                        served version of every CRD in FILE...

Later files win when two define the same group, kind and version (pass Gateway API
experimental before standard so the standard schema is the one validated against).

The schemas are strict: every object schema with `properties` and no `additionalProperties`
or `x-kubernetes-preserve-unknown-fields` gets `additionalProperties: false`, so misspelt
fields fail. `maxItems`, `pattern`, `enum` and ranges are kept (kustomize and plain YAML
parsing do not check them). CEL rules (`x-kubernetes-validations`) are not evaluated.

kubeconform:
  kubeconform -strict -summary \
    -schema-location 'OUT/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json' FILE...

Requires Python 3.9+ and PyYAML.
"""

import hashlib
import json
import os
import sys
import urllib.request

import yaml

KG = "https://raw.githubusercontent.com/kgateway-dev/kgateway/v2.5.2/install/helm/kgateway-crds/templates"

SOURCES = [
    ("gwapi-experimental.yaml",
     "https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/experimental-install.yaml",
     "e6d2d3407717f54b579b22ad4d164b6863895b3524f21250b0da0c1ff9a05d53"),
    ("gwapi-standard.yaml",
     "https://github.com/kubernetes-sigs/gateway-api/releases/download/v1.7.0/standard-install.yaml",
     "4e2602c4cbe1afbc394d86f4ac6522e1a5263b01133bba1e40a6d1a549e753a1"),
    ("envoy-gateway-crds.yaml",
     "https://github.com/envoyproxy/gateway/releases/download/v1.10.0/envoy-gateway-crds.yaml",
     "c3cdee42c9224968d2d3174da16cdb3260711b15355be651fe7b25031e4006b5"),
    ("kg-backendconfigpolicies.yaml", KG + "/gateway.kgateway.dev_backendconfigpolicies.yaml",
     "eb060cdd96d3f26b059e892126e66c68dc2ff94444f76a82e4d4c30517f8a9ff"),
    ("kg-gatewayextensions.yaml", KG + "/gateway.kgateway.dev_gatewayextensions.yaml",
     "b1eff9d945f4f3ecfe2d4c17af201f91a11227da82e1a35fa8261790ed734e1f"),
    ("kg-listenerpolicies.yaml", KG + "/gateway.kgateway.dev_listenerpolicies.yaml",
     "f0a67d03634c08f37131373f5d6e48df402af8e80eb4e3712012369e4e6164d3"),
    ("kg-trafficpolicies.yaml", KG + "/gateway.kgateway.dev_trafficpolicies.yaml",
     "1a14631845149da52913e77300a0c9a0a3c273c6e577f28c137aaa6a6dbddef5"),
    ("istio-crd-all.gen.yaml",
     "https://raw.githubusercontent.com/istio/istio/1.32.0/manifests/charts/base/files/crd-all.gen.yaml",
     "c65d3908ee5eefea7cb5f3baad2622455fd7b483e920ee428500b44da73f2601"),
    ("traefik-crd-definition-v1.yml",
     "https://raw.githubusercontent.com/traefik/traefik/v3.7.20/docs/content/reference/dynamic-configuration/kubernetes-crd-definition-v1.yml",
     "ecbe44ea9b011cda1b562716175b882d59cf6561fe6d3e5832df7ee072687d17"),
]


def fetch(directory):
    """Download SOURCES into an empty directory and verify their digests."""
    os.makedirs(directory, exist_ok=True)
    if os.listdir(directory):
        sys.exit(f"{directory} is not empty")
    for name, url, digest in SOURCES:
        with urllib.request.urlopen(url, timeout=60) as resp:
            data = resp.read()
        got = hashlib.sha256(data).hexdigest()
        if got != digest:
            sys.exit(f"{name}: sha256 {got}, expected {digest}")
        with open(os.path.join(directory, name), "wb") as f:
            f.write(data)
        print(f"{name} {len(data)} bytes ok")


def strict(node):
    """Rewrite one schema node in place (recursively) for kubeconform."""
    if isinstance(node, list):
        for item in node:
            strict(item)
        return
    if not isinstance(node, dict):
        return
    node.pop("description", None)
    if node.get("x-kubernetes-int-or-string") and not any(k in node for k in ("anyOf", "oneOf")):
        node["anyOf"] = [{"type": "integer"}, {"type": "string"}]
    if node.pop("nullable", False) and isinstance(node.get("type"), str):
        node["type"] = [node["type"], "null"]
    preserve = node.get("x-kubernetes-preserve-unknown-fields") is True
    if "properties" in node and "additionalProperties" not in node and not preserve:
        node["additionalProperties"] = False
    for key, value in list(node.items()):
        if key == "properties" and isinstance(value, dict):
            for sub in value.values():
                strict(sub)
        elif key in ("items", "additionalProperties", "not") and isinstance(value, dict):
            strict(value)
        elif key in ("allOf", "anyOf", "oneOf") and isinstance(value, list):
            strict(value)


def convert(out, files):
    """Write one JSON schema per served CRD version."""
    written = {}
    for path in files:
        with open(path, encoding="utf-8") as f:
            docs = list(yaml.safe_load_all(f))
        for doc in docs:
            if not isinstance(doc, dict) or doc.get("kind") != "CustomResourceDefinition":
                continue
            group = doc["spec"]["group"]
            kind = doc["spec"]["names"]["kind"]
            for version in doc["spec"]["versions"]:
                if not version.get("served", True):
                    continue
                schema = version.get("schema", {}).get("openAPIV3Schema")
                if schema is None:
                    continue
                strict(schema)
                props = schema.setdefault("properties", {})
                props.setdefault("apiVersion", {"type": "string"})
                props.setdefault("kind", {"type": "string"})
                props.setdefault("metadata", {"type": "object"})
                target_dir = os.path.join(out, group)
                os.makedirs(target_dir, exist_ok=True)
                target = os.path.join(target_dir, f"{kind.lower()}_{version['name']}.json")
                with open(target, "w", encoding="utf-8") as f:
                    json.dump(schema, f, indent=1, sort_keys=True)
                written[target] = path
    for target, source in sorted(written.items()):
        print(f"{os.path.relpath(target, out)} <- {os.path.basename(source)}")
    print(f"{len(written)} schemas")


def main(argv):
    if len(argv) == 3 and argv[1] == "fetch":
        fetch(argv[2])
    elif len(argv) >= 4 and argv[1] == "convert":
        convert(argv[2], argv[3:])
    else:
        sys.exit(__doc__)


if __name__ == "__main__":
    main(sys.argv)
