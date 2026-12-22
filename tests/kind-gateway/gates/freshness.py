"""Policy-freshness clients (contract section 6, policy freshness gate).

Runs inside the harness pod. Prints one JSON event per line on stdout. The driver
(freshness.sh) patches the FastWafBrokerPolicy and moves the clients through the
phases by writing lines on stdin:

  start:  subscriber "fresh-sub" (MQTT 5) on t/#, publisher "fresh-v5" (MQTT 5) sends
          QoS 1 to t/a every 100 ms
  v311:   publisher "fresh-v311" (MQTT 3.1.1) sends QoS 0 to t/a every 100 ms
  revoke: publisher "fresh-revoke" (MQTT 5, Will on t/will/fresh-revoke) sends QoS 1 to t/b every 100 ms
  identity: publisher "fresh-id" (MQTT 5) sends QoS 1 to t/c every 100 ms
  end:    stop everything and exit
"""

import json
import sys
import threading
import time

import paho.mqtt.client as mqtt
from paho.mqtt.enums import CallbackAPIVersion

HOST = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 1883
LOCK = threading.Lock()


def now_ms() -> int:
    return int(time.time() * 1000)


def emit(**ev) -> None:
    ev["ts"] = now_ms()
    with LOCK:
        sys.stdout.write(json.dumps(ev) + "\n")
        sys.stdout.flush()


def rc_value(rc) -> int:
    try:
        return int(rc.value)
    except AttributeError:
        return int(rc)


class Client(mqtt.Client):
    """Records the raw reason byte of a server DISCONNECT.

    paho-mqtt 2.1.0 parses the reason code only when the DISCONNECT's remaining length is above 2,
    so a valid DISCONNECT that carries just the reason code (remaining length 1) reaches
    on_disconnect as reason 0. The raw byte is emitted here instead.
    """

    def _handle_disconnect(self):
        raw = bytes(self._in_packet["packet"])
        emit(ev="disconnect_packet", client=self._client_id.decode(), length=len(raw), reason=raw[0] if raw else 0)
        return super()._handle_disconnect()


def make(cid: str, v5: bool, will: str = "") -> mqtt.Client:
    proto = mqtt.MQTTv5 if v5 else mqtt.MQTTv311
    c = Client(CallbackAPIVersion.VERSION2, client_id=cid, protocol=proto)
    c.reconnect_delay_set(1, 2)
    if will:
        c.will_set(will, json.dumps({"c": cid, "will": True}), qos=1)

    def on_connect(client, userdata, flags, rc, props):
        sock = client.socket()
        port = sock.getsockname()[1] if sock else None
        emit(ev="connect", client=cid, rc=rc_value(rc), local_port=port)

    def on_disconnect(client, userdata, flags, rc, props):
        emit(ev="disconnect", client=cid, rc=rc_value(rc))

    def on_publish(client, userdata, mid, rc, props):
        emit(ev="puback", client=cid, mid=mid, rc=rc_value(rc))

    def on_message(client, userdata, msg):
        try:
            body = json.loads(msg.payload)
        except ValueError:
            body = {}
        emit(ev="recv", client=cid, topic=msg.topic, sender=body.get("c"), seq=body.get("seq"), sent=body.get("sent"))

    def on_subscribe(client, userdata, mid, rcs, props):
        emit(ev="suback", client=cid, rcs=[rc_value(r) for r in rcs])

    c.on_connect = on_connect
    c.on_disconnect = on_disconnect
    c.on_publish = on_publish
    c.on_message = on_message
    c.on_subscribe = on_subscribe
    return c


class Publisher(threading.Thread):
    def __init__(self, cid: str, v5: bool, topic: str, qos: int, will: str = ""):
        super().__init__(daemon=True)
        self.cid, self.topic, self.qos = cid, topic, qos
        self.client = make(cid, v5, will)
        self.stop = threading.Event()

    def run(self) -> None:
        self.client.connect(HOST, PORT, keepalive=5)
        self.client.loop_start()
        time.sleep(0.5)
        seq = 0
        while not self.stop.is_set():
            seq += 1
            sent = now_ms()
            payload = json.dumps({"c": self.cid, "seq": seq, "sent": sent})
            info = self.client.publish(self.topic, payload, qos=self.qos)
            emit(ev="pub", client=self.cid, seq=seq, mid=info.mid, sent=sent, rc=info.rc, connected=self.client.is_connected())
            self.stop.wait(0.1)
        self.client.disconnect()
        time.sleep(0.3)
        self.client.loop_stop()


def main() -> None:
    sub = make("fresh-sub", True)
    sub.connect(HOST, PORT, keepalive=5)
    sub.loop_start()
    time.sleep(0.5)
    sub.subscribe("t/#", qos=1)
    time.sleep(0.5)
    pubs = []
    for line in sys.stdin:
        cmd = line.strip()
        emit(ev="phase", name=cmd)
        for p in pubs:
            p.stop.set()
        for p in pubs:
            p.join(5)
        pubs = []
        if cmd == "start":
            pubs = [Publisher("fresh-v5", True, "t/a", 1)]
        elif cmd == "v311":
            pubs = [Publisher("fresh-v311", False, "t/a", 0)]
        elif cmd == "revoke":
            pubs = [Publisher("fresh-revoke", True, "t/b", 1, "t/will/fresh-revoke")]
        elif cmd == "identity":
            pubs = [Publisher("fresh-id", True, "t/c", 1)]
        elif cmd == "end":
            break
        for p in pubs:
            p.start()
    sub.loop_stop()
    emit(ev="done")


if __name__ == "__main__":
    main()
