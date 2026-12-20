"""Adapts the gate manifests (JSON objects or Lists on stdin) to the target cluster; prints JSON.

Environment:
  FWGW_GNS            namespace of the gate objects (default fwgw-gates)
  GATEWAY_CLASS       GatewayClass of the gate Gateways (default fastwaf)
  IMAGE_PULL_POLICY   imagePullPolicy of every container (default: unchanged)
  PULL_SECRET         imagePullSecrets entry for every pod (default: none)
  BROKER_NODE         node (kubernetes.io/hostname) for pods labelled app=broker
  LOAD_NODE           node for pods labelled app=harness or app=bench
"""

import json
import os
import sys

GNS = os.environ.get("FWGW_GNS", "fwgw-gates")
CLASS = os.environ.get("GATEWAY_CLASS", "fastwaf")
POLICY = os.environ.get("IMAGE_PULL_POLICY", "")
SECRET = os.environ.get("PULL_SECRET", "")
NODES = {"broker": os.environ.get("BROKER_NODE", ""), "harness": os.environ.get("LOAD_NODE", ""),
         "bench": os.environ.get("LOAD_NODE", "")}
CLUSTER_SCOPED = {"Namespace", "GatewayClass", "ClusterRole", "ClusterRoleBinding", "CustomResourceDefinition"}


def node_affinity(node):
    return {"nodeAffinity": {"requiredDuringSchedulingIgnoredDuringExecution": {"nodeSelectorTerms": [
        {"matchExpressions": [{"key": "kubernetes.io/hostname", "operator": "In", "values": [node]}]}]}}}


def adapt_pod(meta, spec):
    if POLICY:
        for c in spec.get("containers", []) + spec.get("initContainers", []):
            c["imagePullPolicy"] = POLICY
    if SECRET:
        spec["imagePullSecrets"] = [{"name": SECRET}]
    node = NODES.get(meta.get("labels", {}).get("app", ""), "")
    if node:
        spec["affinity"] = node_affinity(node)


def adapt(obj):
    kind = obj.get("kind")
    if kind not in CLUSTER_SCOPED:
        obj.setdefault("metadata", {})["namespace"] = GNS
    if kind == "Gateway":
        obj["spec"]["gatewayClassName"] = CLASS
    if kind == "Pod":
        adapt_pod(obj["metadata"], obj["spec"])
    elif kind in ("Deployment", "StatefulSet", "Job"):
        t = obj["spec"]["template"]
        adapt_pod(t.setdefault("metadata", {}), t["spec"])
    return obj


text = sys.stdin.read()
dec = json.JSONDecoder()
docs, i = [], 0
while True:
    while i < len(text) and text[i].isspace():
        i += 1
    if i >= len(text):
        break
    d, i = dec.raw_decode(text, i)
    docs.extend(d["items"] if d.get("kind") == "List" else [d])
items = [adapt(o) for o in docs]
print(json.dumps(items[0] if len(items) == 1 else {"apiVersion": "v1", "kind": "List", "items": items}))
