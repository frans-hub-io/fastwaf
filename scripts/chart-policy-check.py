#!/usr/bin/env python3
"""Check rendered FastWAF chart manifests against the security defaults (contract 10.3).

Usage: chart-policy-check.py RENDERED.yaml...

Checks, per file: every Pod template meets the restricted Pod Security Standard fields the
chart sets (runAsNonRoot, UID/GID 65532, seccomp RuntimeDefault, no privilege escalation,
capabilities drop ALL, read-only root filesystem, no host namespaces or hostPath), has
requests and limits, liveness and readiness probes and no `latest` image; the data plane has
automountServiceAccountToken false on its ServiceAccount and Pod and no RBAC binding; when a
NetworkPolicy is rendered, both components have one with Ingress and Egress; a data-plane
PodDisruptionBudget exists when the data plane runs two or more replicas.

Requires Python 3.9+ and PyYAML.
"""

import sys

import yaml

DATAPLANE_SA = "fastwaf-dataplane"


def pod_errors(name, spec):
    errors = []
    psc = spec.get("securityContext") or {}
    for host in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(host):
            errors.append(f"{name}: {host} set")
    for vol in spec.get("volumes") or []:
        if "hostPath" in vol:
            errors.append(f"{name}: hostPath volume {vol.get('name')}")
    if psc.get("runAsNonRoot") is not True:
        errors.append(f"{name}: pod runAsNonRoot is not true")
    if (psc.get("seccompProfile") or {}).get("type") != "RuntimeDefault":
        errors.append(f"{name}: pod seccompProfile is not RuntimeDefault")
    for c in (spec.get("containers") or []) + (spec.get("initContainers") or []):
        cn = f"{name}/{c.get('name')}"
        sc = c.get("securityContext") or {}
        if sc.get("allowPrivilegeEscalation") is not False:
            errors.append(f"{cn}: allowPrivilegeEscalation is not false")
        if sc.get("privileged"):
            errors.append(f"{cn}: privileged")
        if sc.get("readOnlyRootFilesystem") is not True:
            errors.append(f"{cn}: readOnlyRootFilesystem is not true")
        if (sc.get("capabilities") or {}).get("drop") != ["ALL"]:
            errors.append(f"{cn}: capabilities.drop is not [ALL]")
        if (sc.get("capabilities") or {}).get("add"):
            errors.append(f"{cn}: capabilities.add set")
        uid = sc.get("runAsUser", psc.get("runAsUser"))
        gid = sc.get("runAsGroup", psc.get("runAsGroup"))
        if uid != 65532 or gid != 65532:
            errors.append(f"{cn}: runAsUser/runAsGroup are not 65532")
        if (sc.get("runAsNonRoot", psc.get("runAsNonRoot"))) is not True:
            errors.append(f"{cn}: runAsNonRoot is not true")
        seccomp = (sc.get("seccompProfile") or psc.get("seccompProfile") or {}).get("type")
        if seccomp != "RuntimeDefault":
            errors.append(f"{cn}: seccompProfile is not RuntimeDefault")
        res = c.get("resources") or {}
        for kind in ("requests", "limits"):
            for r in ("cpu", "memory"):
                if r not in (res.get(kind) or {}):
                    errors.append(f"{cn}: resources.{kind}.{r} missing")
        for probe in ("livenessProbe", "readinessProbe"):
            if probe not in c:
                errors.append(f"{cn}: {probe} missing")
        image = c.get("image", "")
        if image.endswith(":latest") or ":" not in image.rsplit("/", 1)[-1]:
            errors.append(f"{cn}: image {image} has no pinned tag")
    return errors


def check(path):
    with open(path, encoding="utf-8") as f:
        docs = [d for d in yaml.safe_load_all(f) if isinstance(d, dict)]
    errors = []
    kinds = {}
    for d in docs:
        kinds.setdefault(d["kind"], []).append(d)
    deployments = {d["metadata"]["name"]: d for d in kinds.get("Deployment", [])}
    for name in ("fastwaf-controller", "fastwaf-dataplane"):
        if name not in deployments:
            errors.append(f"Deployment {name} missing")
    for name, d in deployments.items():
        errors += pod_errors(name, d["spec"]["template"]["spec"])
    dp = deployments.get("fastwaf-dataplane")
    if dp:
        spec = dp["spec"]["template"]["spec"]
        if spec.get("automountServiceAccountToken") is not False:
            errors.append("fastwaf-dataplane: pod automountServiceAccountToken is not false")
        if spec.get("serviceAccountName") != DATAPLANE_SA:
            errors.append("fastwaf-dataplane: unexpected serviceAccountName")
        ports = {p["name"]: p["containerPort"] for p in spec["containers"][0].get("ports", [])}
        if ports.get("snapshot") != 9444:
            errors.append("fastwaf-dataplane: container port 'snapshot' is not 9444")
        hpa = any(h["spec"]["scaleTargetRef"]["name"] == "fastwaf-dataplane"
                  for h in kinds.get("HorizontalPodAutoscaler", []))
        replicas = dp["spec"].get("replicas", 0)
        if hpa:
            replicas = min(h["spec"]["minReplicas"] for h in kinds["HorizontalPodAutoscaler"])
        pdbs = [p for p in kinds.get("PodDisruptionBudget", []) if p["metadata"]["name"] == "fastwaf-dataplane"]
        if replicas >= 2 and not pdbs:
            errors.append("fastwaf-dataplane: no PodDisruptionBudget with 2+ replicas")
    for sa in kinds.get("ServiceAccount", []):
        if sa["metadata"]["name"] == DATAPLANE_SA and sa.get("automountServiceAccountToken") is not False:
            errors.append("ServiceAccount fastwaf-dataplane: automountServiceAccountToken is not false")
    for b in kinds.get("RoleBinding", []) + kinds.get("ClusterRoleBinding", []):
        for s in b.get("subjects") or []:
            if s.get("kind") == "ServiceAccount" and s.get("name") == DATAPLANE_SA:
                errors.append(f"{b['kind']} {b['metadata']['name']} binds the data-plane ServiceAccount")
    nps = {n["metadata"]["name"]: n for n in kinds.get("NetworkPolicy", [])}
    if nps:
        for name in ("fastwaf-controller", "fastwaf-dataplane"):
            n = nps.get(name)
            if not n:
                errors.append(f"NetworkPolicy {name} missing")
            elif sorted(n["spec"].get("policyTypes", [])) != ["Egress", "Ingress"]:
                errors.append(f"NetworkPolicy {name}: policyTypes are not Ingress and Egress")
    for s in kinds.get("Secret", []):
        if s.get("type") != "kubernetes.io/tls":
            errors.append(f"Secret {s['metadata']['name']}: unexpected type {s.get('type')}")
    return errors, len(docs)


def main(argv):
    if len(argv) < 2:
        sys.exit(__doc__)
    failed = False
    for path in argv[1:]:
        errors, count = check(path)
        status = "ok" if not errors else "FAIL"
        print(f"{path}: {count} objects, {status}")
        for e in errors:
            print(f"  {e}")
        failed = failed or bool(errors)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main(sys.argv)
