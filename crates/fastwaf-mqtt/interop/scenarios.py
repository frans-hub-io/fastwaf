"""Interoperability scenarios for the fastwaf-mqtt tap (examples/tap.rs).

Real MQTT 3.1.1 and 5 clients (Eclipse Paho Python 2.x, plus raw sockets for the Will and
the refusals) talk to a real broker through the tap, which decodes every frame in both
directions with fastwaf-mqtt and refuses topics under `denied/`. Usage:

    python3 scenarios.py <tap host> <tap port> <tap log file>

Exits non-zero on the first failed check, and prints one line per check.
"""

import socket
import struct
import sys
import threading
import time
import uuid

import paho.mqtt.client as mqtt
from paho.mqtt.enums import CallbackAPIVersion
from paho.mqtt.packettypes import PacketTypes
from paho.mqtt.properties import Properties

HOST, PORT, LOG = sys.argv[1], int(sys.argv[2]), sys.argv[3]
TIMEOUT = 5.0
RUN = uuid.uuid4().hex[:6]
checks = 0


def check(cond, what):
    global checks
    checks += 1
    print(("PASS " if cond else "FAIL ") + what, flush=True)
    if not cond:
        sys.exit(1)


class Client:
    def __init__(self, name, v5, will=None):
        self.v5 = v5
        self.messages = []
        self.acks = {}
        self.suback = None
        self.connack = None
        self.disconnected = threading.Event()
        self.cond = threading.Condition()
        proto = mqtt.MQTTv5 if v5 else mqtt.MQTTv311
        kwargs = {} if v5 else {"clean_session": True}
        self.c = mqtt.Client(CallbackAPIVersion.VERSION2, client_id=f"{name}-{RUN}", protocol=proto, **kwargs)
        if will:
            self.c.will_set(*will)
        self.c.on_connect = self._on_connect
        self.c.on_message = self._on_message
        self.c.on_publish = self._on_publish
        self.c.on_subscribe = self._on_subscribe
        self.c.on_disconnect = lambda *a: self.disconnected.set()

    def _notify(self):
        with self.cond:
            self.cond.notify_all()

    def _on_connect(self, c, u, flags, rc, props):
        self.connack = rc
        self._notify()

    def _on_message(self, c, u, msg):
        self.messages.append(msg)
        self._notify()

    def _on_publish(self, c, u, mid, rc, props):
        self.acks[mid] = rc
        self._notify()

    def _on_subscribe(self, c, u, mid, rcs, props):
        self.suback = rcs
        self._notify()

    def wait(self, pred):
        deadline = time.time() + TIMEOUT
        with self.cond:
            while not pred():
                left = deadline - time.time()
                if left <= 0:
                    return False
                self.cond.wait(left)
        return True

    def connect(self):
        if self.v5:
            self.c.connect(HOST, PORT, keepalive=30, clean_start=True)
        else:
            self.c.connect(HOST, PORT, keepalive=30)
        self.c.loop_start()
        return self.wait(lambda: self.connack is not None)

    def stop(self):
        self.c.disconnect()
        self.c.loop_stop()


def enc_str(s):
    b = s.encode()
    return struct.pack(">H", len(b)) + b


def varint(n):
    out = b""
    while True:
        d, n = n % 128, n // 128
        out += bytes([d | (0x80 if n else 0)])
        if not n:
            return out


def raw_connect(v5, client_id, will_topic=None, will_payload=b"", will_qos=1):
    flags = 0x02
    payload = enc_str(client_id)
    if will_topic:
        flags |= 0x04 | (will_qos << 3)
        payload += (b"\x00" if v5 else b"") + enc_str(will_topic) + struct.pack(">H", len(will_payload)) + will_payload
    body = enc_str("MQTT") + bytes([5 if v5 else 4, flags]) + struct.pack(">H", 30) + (b"\x00" if v5 else b"") + payload
    return b"\x10" + varint(len(body)) + body


def raw_session(v5, client_id, **will):
    s = socket.create_connection((HOST, PORT), timeout=TIMEOUT)
    s.sendall(raw_connect(v5, client_id, **will))
    return s, s.recv(64)


def scenarios(v5):
    tag = "v5" if v5 else "v3.1.1"
    base = f"it/{RUN}/{tag}"
    sub = Client("sub-" + tag, v5)
    check(sub.connect() and sub.connack == 0, f"{tag}: subscriber connected through the tap")
    sub.c.subscribe([(f"{base}/#", 2), (f"denied/{RUN}/#", 1), (f"$share/g/{base}/shared", 1)])
    check(sub.wait(lambda: sub.suback is not None), f"{tag}: SUBACK received")
    codes = [int(rc.value) if hasattr(rc, "value") else int(rc) for rc in sub.suback]
    refused = 0x87 if v5 else 0x80
    check(codes == [2, refused, 1], f"{tag}: SUBACK spliced, denied filter refused {codes}")

    pub = Client("pub-" + tag, v5)
    check(pub.connect() and pub.connack == 0, f"{tag}: publisher connected")
    infos = [pub.c.publish(f"{base}/q{q}", f"m{q}".encode(), qos=q) for q in (0, 1, 2)]
    for info in infos[1:]:
        info.wait_for_publish(TIMEOUT)
    check(all(i.is_published() for i in infos), f"{tag}: QoS 0, 1, 2 published")
    check(sub.wait(lambda: len([m for m in sub.messages if "/q" in m.topic]) >= 3), f"{tag}: QoS 0, 1, 2 delivered")
    got = {m.topic.rsplit("/", 1)[1]: m.qos for m in sub.messages if "/q" in m.topic}
    check(got == {"q0": 0, "q1": 1, "q2": 2}, f"{tag}: delivered QoS {got}")

    pub.c.publish(f"{base}/retained", b"kept", qos=1, retain=True).wait_for_publish(TIMEOUT)
    late = Client("late-" + tag, v5)
    check(late.connect(), f"{tag}: late subscriber connected")
    late.c.subscribe(f"{base}/retained", 1)
    check(late.wait(lambda: late.messages), f"{tag}: retained message delivered")
    check(late.messages[0].retain and late.messages[0].payload == b"kept", f"{tag}: retain flag on delivery")
    pub.c.publish(f"{base}/retained", b"", qos=1, retain=True).wait_for_publish(TIMEOUT)

    s, ack = raw_session(v5, f"will-{tag}-{RUN}", will_topic=f"{base}/will", will_payload=b"gone")
    check(ack[:1] == b"\x20" and ack[3] == 0, f"{tag}: client with a Will accepted")
    s.close()
    check(sub.wait(lambda: any(m.topic.endswith("/will") for m in sub.messages)), f"{tag}: Will published on network loss")

    if v5:
        props = Properties(PacketTypes.PUBLISH)
        props.TopicAlias = 1
        pub.c.publish(f"{base}/alias", b"a1", qos=1, properties=props).wait_for_publish(TIMEOUT)
        props = Properties(PacketTypes.PUBLISH)
        props.TopicAlias = 1
        pub.c.publish("", b"a2", qos=1, properties=props).wait_for_publish(TIMEOUT)
        check(sub.wait(lambda: len([m for m in sub.messages if m.topic.endswith("/alias")]) >= 2), f"{tag}: topic alias resolved by the broker")
        info = pub.c.publish(f"denied/{RUN}/x", b"no", qos=1)
        check(pub.wait(lambda: info.mid in pub.acks), f"{tag}: denied QoS 1 PUBLISH acknowledged")
        check(int(pub.acks[info.mid].value) == 0x87, f"{tag}: PUBACK 0x87 for the denied topic")
        info = pub.c.publish(f"denied/{RUN}/y", b"no", qos=2)
        check(pub.wait(lambda: info.mid in pub.acks), f"{tag}: denied QoS 2 PUBLISH acknowledged")
        rc = int(pub.acks[info.mid].value)
        check(rc in (0x87, 0x92), f"{tag}: denied QoS 2 refused with {rc:#04x} (PUBREC 0x87; PUBCOMP 0x92 if the client sends PUBREL anyway)")
        check(pub.c.is_connected(), f"{tag}: publisher still connected after denials")
    else:
        pub.c.publish(f"denied/{RUN}/x", b"no", qos=0)
        time.sleep(0.3)
        check(pub.c.is_connected(), f"{tag}: denied QoS 0 dropped, connection kept")
        s, ack = raw_session(False, f"bad-{tag}-{RUN}")
        pid = b"\x00\x07"
        topic = enc_str(f"denied/{RUN}/q1")
        s.sendall(b"\x32" + varint(len(topic) + 3) + topic + pid + b"x")
        s.settimeout(TIMEOUT)
        try:
            closed = s.recv(16) == b""
        except ConnectionResetError:
            closed = True
        check(closed, f"{tag}: denied QoS 1 closes the connection (no negative ack in 3.1.1)")
        s.close()

    s, ack = raw_session(v5, f"badwill-{tag}-{RUN}", will_topic=f"denied/{RUN}/will")
    expected = b"\x20\x03\x00\x87\x00" if v5 else b"\x20\x02\x00\x05"
    check(ack == expected, f"{tag}: Will on a denied topic refused with {ack.hex()}")
    s.close()

    check(not any(m.topic.startswith("denied/") for m in sub.messages), f"{tag}: nothing under denied/ reached the subscriber")
    for c in (sub, pub, late):
        c.stop()


scenarios(False)
scenarios(True)
time.sleep(0.5)
log = open(LOG).read().splitlines()
errors = [line for line in log if line.startswith("ERROR")]
check(not errors, f"tap decoded every frame without error ({len(log)} log lines) {errors[:3]}")


def seen(*parts):
    return any(all(p in line for p in parts) for line in log if line.startswith("FRAME"))


for d in ("c2s", "s2c"):
    for q in (0, 1, 2):
        check(seen(f"dir={d}", "PUBLISH", f"qos={q}"), f"tap saw {d} PUBLISH QoS {q}")
    for t in ("PUBREC", "PUBREL", "PUBCOMP", "PUBACK"):
        check(seen(f"dir={d}", t), f"tap saw {d} {t}")
check(seen("dir=s2c", "PUBLISH", "retain=true"), "tap saw a retained delivery")
check(seen("dir=c2s", "CONNECT", "will_qos=1"), "tap saw a CONNECT with a Will")
check(seen("dir=c2s", "PUBLISH topic=-", "alias=Some(1)"), "tap saw an alias-only PUBLISH")
check(seen("dir=c2s", "Version::V311") or seen("dir=c2s", "version=V311"), "tap saw MQTT 3.1.1")
check(seen("dir=c2s", "version=V5"), "tap saw MQTT 5")
print(f"ALL {checks} CHECKS PASSED")
