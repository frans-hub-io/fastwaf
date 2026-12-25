"""One MQTT 3.1.1 connection over TLS with an optional client certificate, for the client-certs gate.

try:  prints `connack=<code>` or `refused`.
hold: prints `open`, publishes every 200 ms and prints `closed <ms>` when the connection ends, or
      `still-open` after --seconds.
"""

import argparse
import socket
import ssl
import time

import rawmqtt


def connect(a) -> tuple[ssl.SSLSocket, int]:
    ctx = ssl.create_default_context(cafile=a.ca)
    if a.cert:
        ctx.load_cert_chain(f"{a.cert}.crt", f"{a.cert}.key")
    raw = socket.create_connection((a.host, a.port), timeout=5)
    s = ctx.wrap_socket(raw, server_hostname="mqtt.example.com")
    s.sendall(rawmqtt.connect(a.client_id))
    head = b""
    while len(head) < 4:
        got = s.recv(4 - len(head))
        if not got:
            raise ConnectionError("closed before CONNACK")
        head += got
    if head[0] != 0x20:
        raise ConnectionError(f"unexpected packet {head.hex()}")
    return s, head[3]


def main() -> None:
    p = argparse.ArgumentParser()
    p.add_argument("what", choices=["try", "hold"])
    p.add_argument("host")
    p.add_argument("--port", type=int, default=8883)
    p.add_argument("--ca", required=True)
    p.add_argument("--cert", default="")
    p.add_argument("--client-id", default="device-1")
    p.add_argument("--seconds", type=float, default=60)
    a = p.parse_args()
    try:
        s, code = connect(a)
    except (OSError, ConnectionError):
        print("refused", flush=True)
        return
    if a.what == "try":
        print(f"connack={code}", flush=True)
        s.close()
        return
    print("open", flush=True)
    start = time.monotonic()
    s.settimeout(0.2)
    while time.monotonic() - start < a.seconds:
        try:
            s.sendall(rawmqtt.publish("t/c", b"x"))
            if not s.recv(64):
                break
        except TimeoutError:
            continue
        except OSError:
            break
    else:
        print("still-open", flush=True)
        return
    print(f"closed {int(time.time() * 1000)}", flush=True)


if __name__ == "__main__":
    main()
