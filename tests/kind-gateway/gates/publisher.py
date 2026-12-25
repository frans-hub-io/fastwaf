"""An MQTT 5 QoS 1 publisher that records the PUBACK reason code of every message.

Usage: publisher.py HOST PORT CLIENT_ID TOPIC INTERVAL_S SECONDS
Prints JSON lines: pub (seq, mid, sent), puback (mid, rc), connect, disconnect.
"""

import json
import sys
import threading
import time

import paho.mqtt.client as mqtt
from paho.mqtt.enums import CallbackAPIVersion

HOST, PORT, CID, TOPIC = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
INTERVAL, SECONDS = float(sys.argv[5]), float(sys.argv[6])
LOCK = threading.Lock()


def emit(**ev):
    ev["ts"] = int(time.time() * 1000)
    with LOCK:
        sys.stdout.write(json.dumps(ev) + "\n")
        sys.stdout.flush()


def rcv(rc):
    return int(getattr(rc, "value", rc))


c = mqtt.Client(CallbackAPIVersion.VERSION2, client_id=CID, protocol=mqtt.MQTTv5)
c.reconnect_delay_set(1, 2)
c.on_connect = lambda cl, u, f, rc, p: emit(ev="connect", rc=rcv(rc))
c.on_disconnect = lambda cl, u, f, rc, p: emit(ev="disconnect", rc=rcv(rc))
c.on_publish = lambda cl, u, mid, rc, p: emit(ev="puback", mid=mid, rc=rcv(rc))
c.connect(HOST, PORT, keepalive=30)
c.loop_start()
time.sleep(1)
end = time.time() + SECONDS
seq = 0
while time.time() < end:
    seq += 1
    info = c.publish(TOPIC, json.dumps({"seq": seq}), qos=1)
    emit(ev="pub", seq=seq, mid=info.mid, sent=int(time.time() * 1000))
    time.sleep(INTERVAL)
c.disconnect()
time.sleep(0.5)
c.loop_stop()
