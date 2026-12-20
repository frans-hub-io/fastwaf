"""A fleet of raw MQTT 5 sessions that records how each connection ends (rolling-restart and
controller-loss gates).

Usage: mqtt_fleet.py HOST PORT COUNT PREFIX SECONDS [RECONNECT_DELAY_S]

Each session connects (clean start, keep-alive 60 s), subscribes to <PREFIX>/<i>, and stays
idle, sending PINGREQ every 30 s. When the connection ends, the session records whether a
DISCONNECT came first and its reason code, waits RECONNECT_DELAY_S and connects again.
Prints JSON lines: {"ev": "up"|"down"|"refused", "id", "ts", ...} and a final summary line.

"down" is only written for a session that got CONNACK success: it is a session that ended.
A connection attempt that ends before CONNACK success is a failed attempt, "refused", with
err "connack" and the CONNACK reason code in rc (0x88 Server unavailable from a proxy whose
upstream could not be reached, contract amendment A14), or err set to the exception name
(reset, timeout, EOF) and rc null.
"""

import asyncio
import json
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import rawmqtt as m  # noqa: E402

HOST, PORT, COUNT, PREFIX, SECONDS = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), sys.argv[4], float(sys.argv[5])
DELAY = float(sys.argv[6]) if len(sys.argv) > 6 else 1.0
END = time.time() + SECONDS
connected = set()


def emit(**ev):
    ev["ts"] = int(time.time() * 1000)
    sys.stdout.write(json.dumps(ev) + "\n")
    sys.stdout.flush()


async def session(i):
    cid = f"{PREFIX}-{i}"
    first = True
    while time.time() < END:
        if not first:
            await asyncio.sleep(DELAY)
        first = False
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(HOST, PORT), 5)
        except (OSError, asyncio.TimeoutError) as e:
            emit(ev="refused", id=cid, err=type(e).__name__)
            continue
        disconnect = None
        established = False
        try:
            w.write(m.connect(cid, keepalive=60, v5=True))
            await w.drain()
            p = await asyncio.wait_for(m.read_packet(r), 10)
            if p is None or p[0] >> 4 != 2 or len(p[1]) < 2 or p[1][1] != 0:
                is_connack = p is not None and p[0] >> 4 == 2 and len(p[1]) >= 2
                emit(ev="refused", id=cid, err="connack" if is_connack else "no_connack",
                     rc=p[1][1] if is_connack else None, detail=None if p is None else p[1][:2].hex())
                w.close()
                continue
            established = True
            w.write(m.subscribe(1, f"{PREFIX}/{i}", v5=True))
            await w.drain()
            connected.add(cid)
            emit(ev="up", id=cid)
            last_ping = time.time()
            while time.time() < END:
                try:
                    p = await asyncio.wait_for(m.read_packet(r), 1.0)
                except asyncio.TimeoutError:
                    if time.time() - last_ping > 30:
                        w.write(b"\xc0\x00")
                        await w.drain()
                        last_ping = time.time()
                    continue
                if p is None:
                    break
                if p[0] >> 4 == 14:
                    disconnect = p[1][0] if p[1] else 0
        except (OSError, asyncio.IncompleteReadError, asyncio.TimeoutError) as e:
            if not established:
                emit(ev="refused", id=cid, err=type(e).__name__, rc=None)
                w.close()
                continue
        if time.time() >= END:
            w.close()
            break
        connected.discard(cid)
        emit(ev="down", id=cid, disconnect=disconnect)
        w.close()


async def main():
    tasks = []
    for i in range(COUNT):
        tasks.append(asyncio.create_task(session(i)))
        await asyncio.sleep(0.01)
    await asyncio.gather(*tasks)
    emit(ev="summary", connected_at_end=len(connected), count=COUNT)


asyncio.run(main())
