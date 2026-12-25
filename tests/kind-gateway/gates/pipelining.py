"""Pipelining check (amendment A10): CONNECT, SUBSCRIBE and PUBLISH in one write.

Usage: pipelining.py HOST [ROUNDS]

For each variant (MQTT 5 and 3.1.1 on the TCP listener 1883, MQTT 5 on the TLS Terminate listener 8883
with SNI mqtt.example.com) and each round, one client writes CONNECT, SUBSCRIBE t/pipe/<id> (QoS 1),
PUBLISH t/pipe/<id> (QoS 1, allowed) and PUBLISH x/denied (denied by the default; QoS 1 with MQTT 5,
QoS 0 with MQTT 3.1.1, where a denied QoS 1 PUBLISH closes the connection) in a single write, then
reads. Expected: CONNACK 0x00 first, SUBACK granting QoS 1, PUBACK for the allowed PUBLISH (MQTT 5
reason 0x00), PUBACK 0x87 for the denied one (MQTT 5) or nothing (3.1.1), its own message delivered
back, and a PINGRESP afterwards on the same connection. Prints one TSV row per check (name, measured, threshold,
PASS or FAIL).
"""

import asyncio
import os
import ssl
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rawmqtt as m  # noqa: E402

HOST = sys.argv[1]
ROUNDS = int(sys.argv[2]) if len(sys.argv) > 2 else 20


def publish_q1(topic, pid, payload, v5):
    return m.packet(0x32, m.s(topic) + struct.pack("!H", pid) + (b"\x00" if v5 else b"") + payload)


async def one(cid, port, v5, tls):
    ctx = None
    if tls:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    r, w = await asyncio.wait_for(asyncio.open_connection(
        HOST, port, ssl=ctx, server_hostname="mqtt.example.com" if tls else None), 10)
    topic = f"t/pipe/{cid}"
    payload = f"pipelined {cid}".encode()
    burst = (m.connect(cid, keepalive=30, v5=v5) + m.subscribe(1, topic, qos=1, v5=v5)
             + publish_q1(topic, 2, payload, v5)
             + (publish_q1("x/denied", 3, b"no", v5) if v5 else m.publish("x/denied", b"no")))
    t0 = time.monotonic()
    w.write(burst)
    await w.drain()
    res = {"order": [], "connack": None, "suback": None, "puback2": None, "puback3": None,
           "delivered": False, "pingresp": False, "closed": False, "connack_ms": None}
    pinged = False
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        try:
            p = await asyncio.wait_for(m.read_packet(r), max(0.1, deadline - time.monotonic()))
        except asyncio.TimeoutError:
            break
        if p is None:
            res["closed"] = True
            break
        first, body = p
        t = first >> 4
        res["order"].append(t)
        if t == 2:
            res["connack"] = body[1]
            res["connack_ms"] = (time.monotonic() - t0) * 1000
        elif t == 9:
            res["suback"] = body[3] if v5 else body[2]
        elif t == 4:
            pid = struct.unpack("!H", body[:2])[0]
            rc = body[2] if v5 and len(body) > 2 else 0
            res["puback2" if pid == 2 else "puback3"] = rc
        elif t == 3:
            tl = struct.unpack("!H", body[:2])[0]
            if body[2:2 + tl].decode() == topic and body.endswith(payload):
                res["delivered"] = True
                if (first >> 1) & 3:
                    pid = body[2 + tl:4 + tl]
                    w.write(m.packet(0x40, pid + (b"\x00" if v5 else b"")))
                    await w.drain()
        elif t == 13:
            res["pingresp"] = True
            break
        if (not pinged and res["delivered"] and res["suback"] is not None and res["puback2"] is not None
                and (res["puback3"] is not None or not v5)):
            w.write(b"\xc0\x00")
            await w.drain()
            pinged = True
    w.write(m.disconnect())
    try:
        await w.drain()
    except OSError:
        pass
    w.close()
    return res


async def main():
    variants = [("MQTT 5, TCP listener", 1883, True, False), ("MQTT 3.1.1, TCP listener", 1883, False, False),
                ("MQTT 5, TLS Terminate listener", 8883, True, True)]
    rows = []
    for name, port, v5, tls in variants:
        results = []
        for i in range(ROUNDS):
            try:
                results.append(await one(f"pipe-{port}-{'5' if v5 else '4'}-{i}", port, v5, tls))
            except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError) as e:
                results.append({"error": type(e).__name__})
        n = len(results)
        ok = [x for x in results if "error" not in x]
        first = sum(1 for x in ok if x["order"] and x["order"][0] == 2 and x["connack"] == 0)
        sub = sum(1 for x in ok if x["suback"] == 1)
        pub = sum(1 for x in ok if x["puback2"] == 0)
        deliv = sum(1 for x in ok if x["delivered"])
        ping = sum(1 for x in ok if x["pingresp"] and not x["closed"])
        rows.append((f"{name}: CONNACK 0x00 is the first packet", f"{first} of {n}", f"{n} of {n}", first == n))
        rows.append((f"{name}: SUBACK grants QoS 1 for the pipelined SUBSCRIBE", f"{sub} of {n}", f"{n} of {n}", sub == n))
        rows.append((f"{name}: PUBACK for the pipelined allowed PUBLISH" + (" (reason 0x00)" if v5 else ""), f"{pub} of {n}", f"{n} of {n}", pub == n))
        rows.append((f"{name}: own pipelined message delivered back", f"{deliv} of {n}", f"{n} of {n}", deliv == n))
        rows.append((f"{name}: PINGRESP afterwards on the same connection", f"{ping} of {n}", f"{n} of {n}", ping == n))
        if v5:
            den = sum(1 for x in ok if x["puback3"] == 0x87)
            rows.append((f"{name}: pipelined denied PUBLISH gets PUBACK 0x87", f"{den} of {n}", f"{n} of {n}", den == n))
        else:
            quiet = sum(1 for x in ok if x["puback3"] is None and x["pingresp"] and not x["closed"])
            rows.append((f"{name}: pipelined denied QoS 0 PUBLISH dropped without an answer or a close", f"{quiet} of {n}", f"{n} of {n}", quiet == n))
        cms = sorted(x["connack_ms"] for x in ok if x["connack_ms"] is not None)
        if cms:
            rows.append((f"{name}: CONNACK after the write, median / max", f"{cms[len(cms) // 2]:.1f} / {cms[-1]:.1f} ms", "recorded", True))
        errs = [x["error"] for x in results if "error" in x]
        if errs:
            rows.append((f"{name}: client errors", ", ".join(errs), "0", False))
    for name, got, thr, ok in rows:
        print(f"{name}\t{got}\t{thr}\t{'PASS' if ok else 'FAIL'}")


asyncio.run(main())
