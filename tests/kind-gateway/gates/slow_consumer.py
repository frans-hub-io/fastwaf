"""Slow-consumer gate clients (contract section 6).

Usage: slow_consumer.py HOST PORT STALLED POD_IPS [PUBLISH_SECONDS [BROKER_HOST]]

N raw clients CONNECT, read the CONNACK, SUBSCRIBE big/# and then never read. A publisher sends 64 KiB QoS 0
messages to big/x at 1 MiB/s for PUBLISH_SECONDS. A probe client publishes QoS 0 to lat/p every
20 ms and reads its own messages back; its round-trip latency is the "other sessions' publish
latency" (phase "load" while the publisher runs). With BROKER_HOST, a second probe does the
same directly against the broker (topic lat/d), to tell broker latency from proxy latency.
Proxy metrics are sampled every second. Prints one JSON summary line at the end.
"""

import asyncio
import json
import os
import statistics
import struct
import sys
import time
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rawmqtt as m  # noqa: E402

HOST, PORT, N, IPS = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4].split(",")
PUBLISH_S = float(sys.argv[5]) if len(sys.argv) > 5 else 20.0
BROKER = sys.argv[6] if len(sys.argv) > 6 else None
BASELINE_S = 20.0
WAIT_CLOSE_S = 75.0


def scrape(ip):
    want = ("fastwaf_gw_process_resident_memory_bytes", "fastwaf_gw_conn_buffered_bytes_max",
            "fastwaf_gw_conn_buffered_bytes_peak", "fastwaf_gw_buffered_bytes", "fastwaf_gw_sessions_closed_total",
            "fastwaf_gw_connections_open", "fastwaf_gw_budget_bytes")
    out = {}
    try:
        with urllib.request.urlopen(f"http://{ip}:9090/metrics", timeout=3) as r:
            for line in r.read().decode().splitlines():
                if line.startswith(want):
                    k, v = line.rsplit(" ", 1)
                    out[k] = float(v)
    except OSError as e:
        out["error"] = str(e)
    return out


class Probe:
    def __init__(self, host, cid, topic):
        self.lat = []
        self.phase = "baseline"
        self.host, self.cid, self.topic = host, cid, topic

    async def run(self, stop):
        r, w = await asyncio.open_connection(self.host, PORT)
        w.write(m.connect(self.cid, keepalive=30))
        await w.drain()
        await m.read_packet(r)
        w.write(m.subscribe(1, self.topic))
        await w.drain()
        await m.read_packet(r)

        async def reader():
            while True:
                p = await m.read_packet(r)
                if p is None:
                    return
                first, body = p
                if first >> 4 == 3:
                    tl = struct.unpack("!H", body[:2])[0]
                    payload = body[2 + tl:]
                    sent, phase = struct.unpack("!d", payload[:8])[0], payload[8:].decode()
                    self.lat.append((phase, (time.time() - sent) * 1000.0))

        rt = asyncio.create_task(reader())
        last_ping = time.time()
        while not stop.is_set():
            w.write(m.publish(self.topic, struct.pack("!d", time.time()) + self.phase.encode()))
            if time.time() - last_ping > 10:
                w.write(b"\xc0\x00")
                last_ping = time.time()
            await w.drain()
            await asyncio.sleep(0.02)
        rt.cancel()
        w.close()


async def stalled(i, conns):
    r, w = await asyncio.open_connection(HOST, PORT)
    w.write(m.connect(f"sc-stalled-{i}", keepalive=0))
    await w.drain()
    # The proxy refuses packets pipelined before the broker's CONNACK (GW-7), so the client
    # reads the CONNACK, subscribes, and from then on never reads (not even the SUBACK).
    await m.read_packet(r)
    w.write(m.subscribe(1, "big/#"))
    await w.drain()
    conns.append((r, w))


async def publisher(stop_at):
    r, w = await asyncio.open_connection(HOST, PORT)
    w.write(m.connect("sc-publisher", keepalive=0))
    await w.drain()
    await m.read_packet(r)
    payload = os.urandom(64 * 1024)
    sent = 0
    t0 = time.time()
    while time.time() < stop_at:
        w.write(m.publish("big/x", payload))
        await w.drain()
        sent += 1
        nxt = t0 + sent / 16.0
        await asyncio.sleep(max(0.0, nxt - time.time()))
    w.write(m.disconnect())
    await w.drain()
    w.close()
    return sent


async def main():
    loop = asyncio.get_running_loop()
    samples = []
    stop_sampling = asyncio.Event()
    t_start = time.time()

    async def sampler():
        while not stop_sampling.is_set():
            t = time.time()
            row = {"t": round(t - t_start, 3)}
            for ip in IPS:
                row[ip] = await loop.run_in_executor(None, scrape, ip)
            samples.append(row)
            await asyncio.sleep(max(0.0, 1.0 - (time.time() - t)))

    st = asyncio.create_task(sampler())
    probes = [Probe(HOST, "sc-probe", "lat/p")]
    if BROKER:
        probes.append(Probe(BROKER, "sc-probe-direct", "lat/d"))
    stop_probe = asyncio.Event()
    pts = [asyncio.create_task(p.run(stop_probe)) for p in probes]
    await asyncio.sleep(BASELINE_S)
    marks = {"baseline_end": time.time() - t_start}
    conns = []
    await asyncio.gather(*(stalled(i, conns) for i in range(N)))
    await asyncio.sleep(2)
    for p in probes:
        p.phase = "load"
    marks["load_start"] = time.time() - t_start
    sent = await publisher(time.time() + PUBLISH_S)
    for p in probes:
        p.phase = "after"
    marks["publish_end"] = time.time() - t_start
    await asyncio.sleep(WAIT_CLOSE_S)
    marks["end"] = time.time() - t_start
    stop_probe.set()
    await asyncio.gather(*pts)
    stop_sampling.set()
    await st
    for _, w in conns:
        w.transport.abort()

    def pct(xs, q):
        xs = sorted(xs)
        return xs[min(len(xs) - 1, int(q * len(xs)))] if xs else None

    def summary(probe):
        out = {}
        for phase in ("baseline", "load", "after"):
            xs = [x for p, x in probe.lat if p == phase]
            out[f"{phase}_p50"] = pct(xs, 0.5)
            out[f"{phase}_p99"] = pct(xs, 0.99)
            out[f"{phase}_n"] = len(xs)
            out[f"{phase}_mean"] = statistics.mean(xs) if xs else None
        return out

    print(json.dumps({
        "stalled": N, "published": sent, "marks": marks,
        "latency_ms": summary(probes[0]),
        "latency_direct_ms": summary(probes[1]) if BROKER else None,
        "samples": samples,
    }))


asyncio.run(main())
