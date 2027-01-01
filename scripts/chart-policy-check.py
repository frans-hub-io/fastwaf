#!/usr/bin/env python3
"""Check rendered FastWAF chart manifests against the security defaults (contract 10.3).

Usage: chart-policy-check.py [--gateway-only] RENDERED.yaml...

Checks, per file: every Pod template meets the restricted Pod Security Standard fields the
chart sets (runAsNonRoot, UID/GID 65532, seccomp RuntimeDefault, no privilege escalation,
capabilities drop ALL, read-only root filesystem, no host namespaces or hostPath), has
requests and limits, liveness and readiness probes and no `latest` image; the data plane has
automountServiceAccountToken false on its ServiceAccount and Pod and no RBAC binding; when a
NetworkPolicy is rendered, both components have one with Ingress and Egress; a data-plane
PodDisruptionBudget exists when the data plane runs two or more replicas. The gateway
controller has no Deployment or ServiceAccount of its own. With --gateway-only
(dataplane.enabled false) no data-plane object is rendered at all, except the certificate the
controller reads the data-plane CA from, and the controller runs `gateway controller`.
Internal mTLS: each
component trusts only `ca.crt` of the other component's Secret; a chart-managed cert-manager setup
issues the controller certificate from the dedicated `fastwaf-controller-ca` Issuer (client auth
only) and the data-plane certificate for server auth only; rendered Secrets hold no CA key and
the two leaf certificates have different CAs.

Console (Enterprise, when rendered): the console Deployment and the migration Job meet the same
Pod fields (the Job without probes); the console ServiceAccount is bound only to read verbs (plus
its collector Lease), never to Secrets, and to ConfigMaps only by name (fastwaf-entitlements, and
fastwaf-feed-state when the rule feed is rendered); the rule feed Role is fixed, and its NetworkPolicy
opens 0.0.0.0/0 only without the private ranges and never ::/0;
the console container never mounts the schema-owner login; besides the two internal leaf
Secrets, only the console collector certificate and the console CA (cert-manager mode, by
design) may hold a private key.

The trial database StatefulSet (when rendered) runs under its own
ServiceAccount (never "default") that is rendered, mounts no token (pod and ServiceAccount) and
has no RBAC binding.

Requires Python 3.9+ and PyYAML.
"""

import ipaddress
import sys

import yaml

DATAPLANE_SA = "fastwaf-dataplane"
CONSOLE_SA = "fastwaf-console"
KEY_SECRETS = ("fastwaf-controller-tls", "fastwaf-dataplane-tls", "fastwaf-console-collector-tls", "fastwaf-console-ca", "fastwaf-dataplane-gateway-tls", "fastwaf-gateway-client", "fastwaf-gateway-ca", "fastwaf-gateway-controller-tls", "fastwaf-gateway-proxy-tls", "fastwaf-gateway-mtls-ca")
READ_VERBS = {"get", "list", "watch"}


def pod_errors(name, spec, probes=True):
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
            if probes and c in (spec.get("containers") or []) and probe not in c:
                errors.append(f"{cn}: {probe} missing")
        image = c.get("image", "")
        if image.endswith(":latest") or ":" not in image.rsplit("/", 1)[-1]:
            errors.append(f"{cn}: image {image} has no pinned tag")
    return errors


PRIVATE = ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8"]

FEED_RULES = [
    {"apiGroups": ["fastwaf.franshub.io"], "resources": ["fastwafrulesets"], "verbs": ["get", "list", "create", "update"]},
    {"apiGroups": [""], "resources": ["configmaps"], "resourceNames": ["fastwaf-feed-state"], "verbs": ["get", "update"]},
]


def tls_errors(kinds, deployments):
    errors = []
    own = {}
    peer = {}
    for name, d in deployments.items():
        for vol in d["spec"]["template"]["spec"].get("volumes") or []:
            sec = vol.get("secret") or {}
            if vol.get("name") == "tls":
                own[name] = sec.get("secretName")
            if vol.get("name") == "peer-ca":
                peer[name] = sec.get("secretName")
                if [i.get("key") for i in sec.get("items") or []] != ["ca.crt"]:
                    errors.append(f"{name}: peer-ca volume does not mount ca.crt only")
    other = {"fastwaf-controller": "fastwaf-dataplane", "fastwaf-dataplane": "fastwaf-controller"}
    for name, o in other.items():
        if name in deployments and o in deployments and peer.get(name) != own.get(o):
            errors.append(f"{name}: does not trust the CA in the {o} Secret")
    certs = {c["spec"]["secretName"]: c for c in kinds.get("Certificate", [])}
    ctl = certs.get("fastwaf-controller-tls")
    if ctl:
        ref = ctl["spec"].get("issuerRef") or {}
        if (ref.get("name"), ref.get("kind")) != ("fastwaf-controller-ca", "Issuer"):
            errors.append("Certificate fastwaf-controller: not issued by Issuer fastwaf-controller-ca")
        if sorted(ctl["spec"].get("usages") or []) != ["client auth", "digital signature"]:
            errors.append("Certificate fastwaf-controller: usages are not client auth only")
        for secret, c in certs.items():
            if secret not in ("fastwaf-controller-tls", "fastwaf-controller-ca") and \
                    (c["spec"].get("issuerRef") or {}).get("name") == "fastwaf-controller-ca":
                errors.append(f"Certificate {c['metadata']['name']}: issued by the controller CA")
    dpc = certs.get("fastwaf-dataplane-tls")
    if dpc and sorted(dpc["spec"].get("usages") or []) != ["digital signature", "server auth"]:
        errors.append("Certificate fastwaf-dataplane: usages are not server auth only")
    secrets = {s["metadata"]["name"]: s for s in kinds.get("Secret", [])}
    for name, sec in secrets.items():
        if name not in KEY_SECRETS and "tls.key" in (sec.get("data") or {}):
            errors.append(f"Secret {name}: holds a private key")
    a = (secrets.get("fastwaf-controller-tls") or {}).get("data") or {}
    b = (secrets.get("fastwaf-dataplane-tls") or {}).get("data") or {}
    if a and b and a.get("ca.crt") == b.get("ca.crt"):
        errors.append("Secrets fastwaf-controller-tls and fastwaf-dataplane-tls share a CA")
    return errors


def feed_errors(kinds):
    errors = []
    for r in kinds.get("Role", []) + kinds.get("ClusterRole", []):
        if r["metadata"]["name"] != "fastwaf-feed":
            continue
        if r["kind"] != "Role" or r["rules"] != FEED_RULES:
            errors.append("fastwaf-feed: rights other than its rule sets and its state ConfigMap")
    policies = [p for p in kinds.get("NetworkPolicy", []) if p["metadata"]["name"] == "fastwaf-feed"]
    if kinds.get("NetworkPolicy") and any(j["metadata"]["name"] == "fastwaf-feed" for j in kinds.get("CronJob", [])) \
            and not policies:
        errors.append("fastwaf-feed: no NetworkPolicy")
    for p in policies:
        if p["spec"].get("policyTypes") != ["Ingress", "Egress"] or p["spec"].get("ingress"):
            errors.append("fastwaf-feed: the NetworkPolicy does not close ingress")
        for peer in [t for r in p["spec"]["egress"] for t in r.get("to") or []]:
            block = peer.get("ipBlock") or {}
            net = ipaddress.ip_network(block.get("cidr", "192.0.2.0/32"))
            if net.version == 6 and net.prefixlen < 3:
                errors.append(f"fastwaf-feed: egress to {net}; 2000::/3 is every public IPv6 address")
            if net.version == 4 and net.prefixlen == 0:
                left_out = [ipaddress.ip_network(e) for e in block.get("except") or []]
                for private in PRIVATE:
                    if not any(ipaddress.ip_network(private).subnet_of(e) for e in left_out):
                        errors.append(f"fastwaf-feed: egress to the private range {private}")
    return errors


def console_errors(kinds, deployments):
    console_maps = ["fastwaf-entitlements"]
    if any(j["metadata"]["name"] == "fastwaf-feed" for j in kinds.get("CronJob", [])):
        console_maps.append("fastwaf-feed-state")
    errors = []
    roles = {(r["kind"], r["metadata"].get("namespace", ""), r["metadata"]["name"]): r
             for r in kinds.get("Role", []) + kinds.get("ClusterRole", [])}
    for b in kinds.get("RoleBinding", []) + kinds.get("ClusterRoleBinding", []):
        if not any(s.get("kind") == "ServiceAccount" and s.get("name") == CONSOLE_SA for s in b.get("subjects") or []):
            continue
        ref = b["roleRef"]
        ns = b["metadata"].get("namespace", "") if ref["kind"] == "Role" else ""
        role = roles.get((ref["kind"], ns, ref["name"]))
        if not role:
            errors.append(f"{b['kind']} {b['metadata']['name']}: {ref['kind']} {ref['name']} not rendered")
            continue
        for r in role.get("rules") or []:
            resources = set(r.get("resources") or [])
            verbs = set(r.get("verbs") or [])
            label = f"{ref['kind']} {ref['name']}"
            if "secrets" in resources:
                errors.append(f"{label}: grants secrets to the console")
            if resources == {"leases"} and r.get("apiGroups") == ["coordination.k8s.io"]:
                if verbs - {"create", "get", "update"} or ("update" in verbs and not r.get("resourceNames")):
                    errors.append(f"{label}: lease rights beyond its own Lease")
                continue
            if verbs - READ_VERBS:
                errors.append(f"{label}: console grants {sorted(verbs - READ_VERBS)} on {sorted(resources)}")
            if "configmaps" in resources and r.get("resourceNames") != console_maps:
                errors.append(f"{label}: console reads ConfigMaps other than {', '.join(console_maps)}")
    d = deployments.get("fastwaf-console")
    if d:
        for c in d["spec"]["template"]["spec"]["containers"]:
            for m in c.get("volumeMounts") or []:
                if m.get("mountPath", "").rstrip("/").endswith("/owner"):
                    errors.append(f"fastwaf-console/{c['name']}: mounts the schema-owner login {m['mountPath']}")
    return errors


def database_errors(kinds):
    errors = []
    accounts = {(a["metadata"].get("namespace", ""), a["metadata"]["name"]): a for a in kinds.get("ServiceAccount", [])}
    for sts in kinds.get("StatefulSet", []):
        name = sts["metadata"]["name"]
        spec = sts["spec"]["template"]["spec"]
        sa = spec.get("serviceAccountName")
        if not sa or sa == "default":
            errors.append(f"{name}: no dedicated serviceAccountName")
            continue
        if spec.get("automountServiceAccountToken") is not False:
            errors.append(f"{name}: pod automountServiceAccountToken is not false")
        account = accounts.get((sts["metadata"].get("namespace", ""), sa))
        if account is None:
            errors.append(f"{name}: ServiceAccount {sa} is not rendered")
        elif account.get("automountServiceAccountToken") is not False:
            errors.append(f"ServiceAccount {sa}: automountServiceAccountToken is not false")
        for b in kinds.get("RoleBinding", []) + kinds.get("ClusterRoleBinding", []):
            for s in b.get("subjects") or []:
                if s.get("kind") == "ServiceAccount" and s.get("name") == sa:
                    errors.append(f"{b['kind']} {b['metadata']['name']} binds the {name} ServiceAccount")
    return errors


def gateway_errors(docs, deployments, gateway_only):
    errors = []
    for d in docs:
        kind, name = d["kind"], d["metadata"]["name"]
        if kind in ("Deployment", "ServiceAccount", "PodDisruptionBudget", "NetworkPolicy") and name == "fastwaf-gateway-controller":
            errors.append(f"{kind} {name}: the gateway controller runs in the fastwaf-controller Deployment")
        if gateway_only and name.startswith("fastwaf-dataplane") and kind not in ("Secret", "Certificate"):
            errors.append(f"{kind} {name}: data-plane object rendered without the data plane")
    d = deployments.get("fastwaf-controller")
    if not d:
        return errors
    spec = d["spec"]["template"]["spec"]
    container = spec["containers"][0]
    gateway = (container.get("args") or [])[:2] == ["gateway", "controller"]
    if gateway_only and not gateway:
        errors.append("fastwaf-controller: does not run the gateway controller")
    if not gateway:
        return errors
    ports = {p["name"]: p["containerPort"] for p in container.get("ports", [])}
    if ports.get("admin") != 9090 or ports.get("gateway-admin") != 9091:
        errors.append("fastwaf-controller: admin ports are not admin 9090 and gateway-admin 9091")
    if container.get("readinessProbe", {}).get("httpGet", {}).get("port") != "gateway-admin":
        errors.append("fastwaf-controller: readiness does not probe gateway-admin")
    mounts = {m["name"]: m["mountPath"] for m in container.get("volumeMounts", [])}
    if mounts.get("tls") != "/etc/fastwaf/tls" or mounts.get("gateway-tls") != "/etc/fastwaf/gateway-tls":
        errors.append("fastwaf-controller: the two client certificates are not mounted apart")
    return errors


def check(path, gateway_only=False):
    with open(path, encoding="utf-8") as f:
        docs = [d for d in yaml.safe_load_all(f) if isinstance(d, dict)]
    errors = []
    kinds = {}
    for d in docs:
        kinds.setdefault(d["kind"], []).append(d)
    deployments = {d["metadata"]["name"]: d for d in kinds.get("Deployment", [])}
    components = ("fastwaf-controller",) if gateway_only else ("fastwaf-controller", "fastwaf-dataplane")
    for name in components:
        if name not in deployments:
            errors.append(f"Deployment {name} missing")
    for name, d in deployments.items():
        errors += pod_errors(name, d["spec"]["template"]["spec"])
    for j in kinds.get("Job", []):
        errors += pod_errors(j["metadata"]["name"], j["spec"]["template"]["spec"], probes=False)
    for j in kinds.get("CronJob", []):
        errors += pod_errors(j["metadata"]["name"], j["spec"]["jobTemplate"]["spec"]["template"]["spec"], probes=False)
    errors += feed_errors(kinds)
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
        scalers = [h["spec"]["minReplicas"] for h in kinds.get("HorizontalPodAutoscaler", [])
                   if h["spec"]["scaleTargetRef"]["name"] == "fastwaf-dataplane"]
        scalers += [o["spec"]["minReplicaCount"] for o in kinds.get("ScaledObject", [])
                    if o["spec"]["scaleTargetRef"]["name"] == "fastwaf-dataplane"]
        replicas = dp["spec"].get("replicas", 0)
        if scalers:
            replicas = min(scalers)
        elif "replicas" not in dp["spec"]:
            errors.append("fastwaf-dataplane: no replicas and no autoscaler")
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
        for name in components:
            n = nps.get(name)
            if not n:
                errors.append(f"NetworkPolicy {name} missing")
            elif sorted(n["spec"].get("policyTypes", [])) != ["Egress", "Ingress"]:
                errors.append(f"NetworkPolicy {name}: policyTypes are not Ingress and Egress")
    errors += gateway_errors(docs, deployments, gateway_only)
    errors += tls_errors(kinds, deployments)
    errors += console_errors(kinds, deployments)
    errors += database_errors(kinds)
    for s in kinds.get("Secret", []):
        want = "Opaque" if s["metadata"]["name"] == "fastwaf-challenge" else "kubernetes.io/tls"
        if s.get("type") != want:
            errors.append(f"Secret {s['metadata']['name']}: unexpected type {s.get('type')}")
    return errors, len(docs)


def main(argv):
    gateway_only = "--gateway-only" in argv[1:]
    paths = [a for a in argv[1:] if a != "--gateway-only"]
    if not paths:
        sys.exit(__doc__)
    failed = False
    for path in paths:
        errors, count = check(path, gateway_only)
        status = "ok" if not errors else "FAIL"
        print(f"{path}: {count} objects, {status}")
        for e in errors:
            print(f"  {e}")
        failed = failed or bool(errors)
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main(sys.argv)
