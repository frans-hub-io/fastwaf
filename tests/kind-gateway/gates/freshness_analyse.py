"""Analyse a freshness gate run: prints result rows (name, measured, threshold, PASS/FAIL), tab separated.

Usage: freshness_analyse.py OUT_DIR CLOSED_BEFORE CLOSED_BEFORE_REVOKE CLOSED_AFTER PROGRAMMED_MS_V5 PROGRAMMED_MS_V311
"""

import glob
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from logtime import ts_of  # noqa: E402

out = sys.argv[1]
closed_before, closed_mid, closed_after = (float(x) for x in sys.argv[2:5])
prog_v5, prog_v311 = sys.argv[5], sys.argv[6]

events = [json.loads(l) for l in open(os.path.join(out, "events.jsonl")) if l.strip().startswith("{")]
patches = dict(l.split() for l in open(os.path.join(out, "patches.txt")))
patches = {k: int(v) for k, v in patches.items()}

pods = {}
for f in glob.glob(os.path.join(out, "*.log")):
    applies, audits = [], []
    for line in open(f):
        t = ts_of(line)
        if t is None:
            continue
        if "gateway snapshot applied" in line:
            applies.append(t)
        elif '"kind":"mqtt_decision"' in line:
            audits.append(json.loads(line))
    pods[os.path.basename(f)[:-4]] = (sorted(applies), audits)


def pod_of(client):
    for name, (_, audits) in pods.items():
        if any(a.get("clientId") == client for a in audits):
            return name
    return None


def apply_after(pod, since):
    if pod is None:
        return None
    later = [t for t in pods[pod][0] if t >= since]
    return later[0] if later else None


rows = []


def row(name, got, thr, ok):
    rows.append((name, str(got), thr, "PASS" if ok else "FAIL"))


def publisher_phase(label, client, qos, patch, window_end):
    pod = pod_of(client)
    t_apply = apply_after(pod, patch)
    if t_apply is None:
        row(f"{label}: pod apply event found", "no", "yes", False)
        return
    row(f"{label}: apply latency (policy patch to the pod's apply event), ms", t_apply - patch, "recorded", True)
    pubs = [e for e in events if e["ev"] == "pub" and e["client"] == client]
    acks = {e["mid"]: e["rc"] for e in events if e["ev"] == "puback" and e["client"] == client}
    after = [p for p in pubs if p["sent"] >= t_apply and p["sent"] < window_end]
    before = [p for p in pubs if p["sent"] < patch]
    recv = [e for e in events if e["ev"] == "recv" and e.get("sender") == client and e["topic"] == "t/a"]
    recv_before = [e for e in recv if e["sent"] < patch]
    recv_after = [e for e in recv if t_apply <= e["sent"] < window_end]
    row(f"{label}: messages delivered to the subscriber before the patch", len(recv_before), "> 0 (baseline)", len(recv_before) > 0)
    if qos == 1:
        first = after[0] if after else None
        first_rc = acks.get(first["mid"]) if first else None
        row(f"{label}: PUBACK reason of the first PUBLISH sent after the apply", "none" if first_rc is None else hex(first_rc), "0x87", first_rc == 0x87)
        undenied = sum(1 for p in after if acks.get(p["mid"]) == 0)
        row(f"{label}: PUBLISHes sent after the apply that passed undenied", undenied, "<= 1", undenied <= 1)
        denied = sum(1 for p in after if acks.get(p["mid"]) == 0x87)
        row(f"{label}: PUBLISHes sent after the apply answered with PUBACK 0x87", f"{denied} of {len(after)}", "all but <= 1", denied >= len(after) - 1 and len(after) > 0)
    else:
        row(f"{label}: QoS 0 PUBLISHes sent after the apply", len(after), "> 0", len(after) > 0)
    row(f"{label}: messages on t/a delivered to the subscriber after the apply", len(recv_after), "0", len(recv_after) == 0)
    conns = [e for e in events if e["ev"] == "connect" and e["client"] == client]
    discs = [e for e in events if e["ev"] == "disconnect" and e["client"] == client and e["ts"] < window_end]
    ports = sorted({e["local_port"] for e in conns})
    row(f"{label}: client connects (reconnect callbacks) / local ports", f"{len(conns)} / {len(ports)}", "1 / 1", len(conns) == 1 and len(ports) == 1)
    row(f"{label}: server-side closes of the client before the phase ended", len(discs), "0", len(discs) == 0)


phases = {e["name"]: e["ts"] for e in events if e["ev"] == "phase"}
publisher_phase("MQTT 5 QoS 1", "fresh-v5", 1, patches["deny_v5"], patches["allow_v5"])
publisher_phase("MQTT 3.1.1 QoS 0", "fresh-v311", 0, patches["deny_v311"], patches["allow_v311"])
delta = closed_mid - closed_before
row("sessions closed by the proxy (any reason but client) during both deny phases", int(delta), "0", delta == 0)
row("Programmed=True observed after the MQTT 5 patch, ms (controller status poll)", prog_v5, "recorded", True)
row("Programmed=True observed after the MQTT 3.1.1 patch, ms", prog_v311, "recorded", True)

client = "fresh-revoke"
pod = pod_of(client)
t_apply = apply_after(pod, patches["revoke"])
discs = [e for e in events if e["ev"] == "disconnect" and e["client"] == client]
if t_apply is None or not discs:
    row("revoked client id: closed at its next message", f"apply={t_apply} disconnects={len(discs)}", "DISCONNECT 0x87", False)
else:
    d = discs[0]
    pkts = [e for e in events if e["ev"] == "disconnect_packet" and e["client"] == client]
    if pkts:
        d = dict(d, rc=pkts[0]["reason"])
    pubs_between = [e for e in events if e["ev"] == "pub" and e["client"] == client and t_apply <= e["sent"] < d["ts"]]
    row("revoked client id: reason code of the server's DISCONNECT (raw packet)", hex(d["rc"]) if pkts else "no DISCONNECT packet", "0x87", bool(pkts) and d["rc"] == 0x87)
    row("revoked client id: PUBLISHes sent between the apply and the close", len(pubs_between), "<= 1 (closed at its next message)", len(pubs_between) <= 1)
    row("revoked client id: close after the pod's apply event, ms", d["ts"] - t_apply, "recorded (publish interval 100 ms)", True)
    row("revoked client id: closes counted by the proxy (non-client reasons)", int(closed_after - closed_mid), ">= 1", closed_after - closed_mid >= 1)

for r in rows:
    print("\t".join(r))
