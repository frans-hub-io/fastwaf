"""Soak load from one process: MQTT subscribers, publishers and idle sessions (raw MQTT 3.1.1 and 5).

Usage: soak_fleet.py HOST SECONDS ROLE COUNT FIRST [RATE]

ROLE is sub, pub, idle (TCP listener 1883) or idle-tls (TLS Terminate listener 8883, SNI mqtt.example.com).
Session i (FIRST <= i < FIRST + COUNT) uses client id soak-<ROLE>-<i>, MQTT 5 when i is even and 3.1.1 when
odd, keep-alive 60 s, and a PINGREQ after 30 s without traffic. sub subscribes to soak/<i> at QoS 1 and
acknowledges what it receives; pub publishes 256 B at QoS 1 to soak/<i> once a second; idle-tls subscribes to
soak/tls/<i> and, after each CONNACK, publishes one 17 KiB QoS 0 message to it and reads it back (one full-size TLS
record each way), then stays idle. Sessions connect at RATE
per second (default 100); a closed session reconnects after 1 s. Every 30 s, and at the end, one JSON line with
cumulative counters: sessions up, closes (by kind), reconnects, connect failures, refused CONNACKs, PUBLISH sent,
acknowledged and refused, messages received.
"""

import asyncio
import json
import os
import ssl
import struct
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rawmqtt as m  # noqa: E402

HOST, SECONDS, ROLE, COUNT, FIRST = sys.argv[1], float(sys.argv[2]), sys.argv[3], int(sys.argv[4]), int(sys.argv[5])
RATE = float(sys.argv[6]) if len(sys.argv) > 6 else 100.0
PORT = 8883 if ROLE == "idle-tls" else 1883
END = time.time() + SECONDS
PAYLOAD = b"x" * 256
BIG = b"y" * (17 * 1024)
C = {"up": 0, "closes": {}, "reconnects": 0, "connect_fail": 0, "refused": 0, "sent": 0, "acked": 0, "nacked": 0,
     "recv": 0, "max_up": 0}
TLS = None
if ROLE == "idle-tls":
    TLS = ssl.create_default_context()
    TLS.check_hostname = False
    TLS.verify_mode = ssl.CERT_NONE


def emit(ev):
    out = dict(C)
    out["ev"], out["ts"], out["role"], out["count"] = ev, int(time.time() * 1000), ROLE, COUNT
    sys.stdout.write(json.dumps(out) + "\n")
    sys.stdout.flush()


class Session(asyncio.Protocol):
    def __init__(self, i):
        self.i, self.v5 = i, i % 2 == 0
        self.cid = f"soak-{ROLE}-{i}"
        self.topic = f"soak/tls/{i}" if ROLE == "idle-tls" else f"soak/{i}"
        self.t = None
        self.buf = b""
        self.up = False
        self.disconnect = None
        self.pid = 0
        self.last_tx = time.time()
        self.connects = 0

    def send(self, data):
        if self.t and not self.t.is_closing():
            self.t.write(data)
            self.last_tx = time.time()

    def connection_made(self, transport):
        self.t = transport
        self.buf = b""
        self.disconnect = None
        self.send(m.connect(self.cid, keepalive=60, v5=self.v5))

    def data_received(self, data):
        self.buf += data
        while True:
            if len(self.buf) < 2:
                return
            n, mult, k = 0, 1, 1
            while True:
                if k >= len(self.buf):
                    return
                b = self.buf[k]
                n += (b & 0x7F) * mult
                k += 1
                if not b & 0x80:
                    break
                mult *= 128
            if len(self.buf) < k + n:
                return
            first, body = self.buf[0], self.buf[k:k + n]
            self.buf = self.buf[k + n:]
            self.packet(first, body)

    def packet(self, first, body):
        t = first >> 4
        if t == 2:
            if body[1] != 0:
                C["refused"] += 1
                self.t.close()
                return
            self.up = True
            C["up"] += 1
            C["max_up"] = max(C["max_up"], C["up"])
            if ROLE == "sub":
                self.send(m.subscribe(1, self.topic, qos=1, v5=self.v5))
            elif ROLE == "idle-tls":
                self.send(m.subscribe(1, self.topic, qos=0, v5=self.v5))
        elif t == 9 and ROLE == "idle-tls":
            self.send(m.publish(self.topic, BIG, v5=self.v5))
        elif t == 3:
            C["recv"] += 1
            if (first >> 1) & 3:
                tl = struct.unpack("!H", body[:2])[0]
                self.send(m.packet(0x40, body[2 + tl:4 + tl] + (b"\x00" if self.v5 else b"")))
        elif t == 4:
            if self.v5 and len(body) > 2 and body[2] >= 0x80:
                C["nacked"] += 1
            else:
                C["acked"] += 1
        elif t == 14:
            self.disconnect = body[0] if body else 0

    def publish(self):
        self.pid = self.pid % 65535 + 1
        self.send(m.packet(0x32, m.s(self.topic) + struct.pack("!H", self.pid) + (b"\x00" if self.v5 else b"") + PAYLOAD))
        C["sent"] += 1

    def connection_lost(self, exc):
        if self.up:
            C["up"] -= 1
            kind = "server_disconnect_%02x" % self.disconnect if self.disconnect is not None else (
                "reset" if exc else "eof")
            C["closes"][kind] = C["closes"].get(kind, 0) + 1
        self.up = False
        self.t = None
        if time.time() < END:
            asyncio.get_running_loop().call_later(1.0, lambda: asyncio.ensure_future(connect(self, True)))


async def connect(s, again):
    if time.time() >= END:
        return
    if again:
        C["reconnects"] += 1
    try:
        await asyncio.wait_for(asyncio.get_running_loop().create_connection(
            lambda: s, HOST, PORT, ssl=TLS, server_hostname="mqtt.example.com" if TLS else None), 10)
    except (OSError, asyncio.TimeoutError):
        C["connect_fail"] += 1
        asyncio.get_running_loop().call_later(1.0, lambda: asyncio.ensure_future(connect(s, True)))


async def main():
    sessions = [Session(i) for i in range(FIRST, FIRST + COUNT)]
    for s in sessions:
        await connect(s, False)
        await asyncio.sleep(1.0 / RATE)
    emit("ramped")
    tick, next_stats = 0, time.time() + 30
    while time.time() < END:
        await asyncio.sleep(0.1)
        tick += 1
        now = time.time()
        for s in sessions[tick % 10::10]:
            if not s.up:
                continue
            if ROLE == "pub":
                s.publish()
            elif now - s.last_tx > 30:
                s.send(b"\xc0\x00")
        if now >= next_stats:
            emit("stats")
            next_stats += 30
    for s in sessions:
        if s.up:
            s.send(m.disconnect())
    await asyncio.sleep(1)
    emit("summary")


asyncio.run(main())
