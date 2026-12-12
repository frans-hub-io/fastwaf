import json
import sys

src, dst, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
endpoint_map = {
    ("10.244.0.10", 3000): ("127.0.0.1", 8080),
    ("10.244.0.11", 9002): ("127.0.0.1", 9002),
    ("10.96.0.10", 3000): ("127.0.0.1", 8080),
    ("10.96.0.11", 9002): ("127.0.0.1", 9002),
}

configs = json.load(open(src))["xds"]["demo/eg"]["configs"]
by_type = {c["@type"].rsplit(".", 1)[-1]: c for c in configs}

assignments = {}
for e in by_type["EndpointsConfigDump"]["dynamicEndpointConfigs"]:
    cla = e["endpointConfig"]
    cla.pop("@type", None)
    for group in cla.get("endpoints", []):
        for lb in group.get("lbEndpoints", []):
            sa = lb["endpoint"]["address"]["socketAddress"]
            host, p = endpoint_map[(sa["address"], int(sa["portValue"]))]
            sa["address"], sa["portValue"] = host, p
    assignments[cla["clusterName"]] = cla

clusters = []
for c in by_type["ClustersConfigDump"]["dynamicActiveClusters"]:
    cluster = c["cluster"]
    cluster.pop("@type", None)
    cluster.pop("edsClusterConfig", None)
    cluster["type"] = "STATIC"
    cluster["loadAssignment"] = assignments[cluster["name"]]
    clusters.append(cluster)

routes = {}
for r in by_type["RoutesConfigDump"]["dynamicRouteConfigs"]:
    rc = r["routeConfig"]
    rc.pop("@type", None)
    routes[rc["name"]] = rc

listeners = []
for l in by_type["ListenersConfigDump"]["dynamicListeners"]:
    listener = l["activeState"]["listener"]
    listener.pop("@type", None)
    chain = listener.get("defaultFilterChain")
    if not chain:
        continue
    listener.pop("accessLog", None)
    hcm = chain["filters"][0]["typedConfig"]
    hcm.pop("accessLog", None)
    hcm["routeConfig"] = routes[hcm.pop("rds")["routeConfigName"]]
    listener["address"]["socketAddress"] = {"address": "127.0.0.1", "portValue": port}
    listeners.append(listener)

bootstrap = {
    "admin": {"address": {"socketAddress": {"address": "127.0.0.1", "portValue": port + 1000}}},
    "staticResources": {"listeners": listeners, "clusters": clusters},
}
json.dump(bootstrap, open(dst, "w"), indent=1)
