"""Samples proxy pods (Kubernetes Ready condition and metrics) every PERIOD seconds.

Usage: sampler.py OUT.jsonl PERIOD SECONDS LABEL_SELECTOR
Runs locally (kubectl on PATH, KUBECONFIG set); metrics are read through the harness pod.
"""

import json
import os
import subprocess
import sys
import time

out, period, seconds, selector = sys.argv[1], float(sys.argv[2]), float(sys.argv[3]), sys.argv[4]
NS = os.environ.get("FWGW_NS", "fastwaf-system")
GNS = os.environ.get("FWGW_GNS", "fwgw-gates")
WANT = ("fastwaf_gw_snapshot_age_seconds", "fastwaf_gw_ready", "fastwaf_gw_listener_bound",
        "fastwaf_gw_connections_open", "fastwaf_gw_sessions_closed_total", "fastwaf_gw_process_resident_memory_bytes",
        "fastwaf_gw_snapshot_apply_total", "fastwaf_gw_buffered_bytes", "fastwaf_gw_budget_bytes",
        "fastwaf_gw_process_anon_rss_bytes", "fastwaf_gw_process_anon_huge_bytes", "fastwaf_gw_heap_live",
        "fastwaf_gw_conn_buffer_capacity_bytes", "fastwaf_gw_mqtt_session_state_bytes", "fastwaf_gw_object_cache",
        "fastwaf_gw_keystore_certificates", "fastwaf_gw_override_active")


def kubectl(*args, timeout=20):
    return subprocess.run([os.environ.get("KUBECTL", "kubectl"), *args], capture_output=True, text=True, timeout=timeout).stdout


end = time.time() + seconds
with open(out, "a") as f:
    while time.time() < end:
        t = time.time()
        sample = {"ts": int(t * 1000), "pods": {}}
        try:
            pods = json.loads(kubectl("-n", NS, "get", "pods", "-l", selector, "-o", "json"))["items"]
            ips = []
            for p in pods:
                name = p["metadata"]["name"]
                ready = any(c["type"] == "Ready" and c["status"] == "True" for c in p.get("status", {}).get("conditions", []))
                ip = p.get("status", {}).get("podIP")
                sample["pods"][name] = {"ready": ready, "ip": ip, "phase": p["status"].get("phase"),
                                        "deleting": "deletionTimestamp" in p["metadata"], "metrics": {}}
                if ip:
                    ips.append(ip)
            if ips:
                text = kubectl("-n", GNS, "exec", "harness", "--", "python3", "/h/metrics.py", ",".join(ips), *WANT)
                by_ip = {v["ip"]: k for k, v in sample["pods"].items()}
                for line in text.splitlines():
                    ip, rest = line.split(" ", 1)
                    if rest.startswith("#error"):
                        sample["pods"][by_ip[ip]]["metrics"]["error"] = rest
                        continue
                    key, val = rest.rsplit(" ", 1)
                    sample["pods"][by_ip[ip]]["metrics"][key] = float(val)
        except (subprocess.SubprocessError, ValueError, KeyError) as e:
            sample["error"] = str(e)
        f.write(json.dumps(sample) + "\n")
        f.flush()
        time.sleep(max(0.0, period - (time.time() - t)))
