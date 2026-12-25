"""Clients that read slowly from a backend that always has data, over a raw TCP route.

Usage: slow_readers.py serve PORT
       slow_readers.py read HOST PORT COUNT SECONDS [RATE [BYTES_PER_S]]

serve accepts connections and writes to each one for as long as it takes data, keeping at most one 16 KiB chunk per
connection in user space. read opens COUNT connections at RATE per second (default 500) with a small receive buffer
and takes BYTES_PER_S (default 1024) from each once a second, so every buffer between the backend and the client
fills up; a closed connection is opened again. Prints one JSON line per 2 s: ts, open, connects, closed, refused, bytes.
"""

import asyncio
import json
import selectors
import socket
import sys
import time

CHUNK = b"z" * 16384


class Source(asyncio.Protocol):
    def connection_made(self, transport):
        self.t = transport
        self.go = True
        transport.set_write_buffer_limits(high=0)
        self.push()

    def push(self):
        while self.go and not self.t.is_closing():
            self.t.write(CHUNK)

    def pause_writing(self):
        self.go = False

    def resume_writing(self):
        self.go = True
        asyncio.get_running_loop().call_soon(self.push)


async def serve(port):
    server = await asyncio.get_running_loop().create_server(Source, "0.0.0.0", port, backlog=4096)
    await server.serve_forever()


def read(host, port, count, seconds, rate, per_s):
    sel = selectors.DefaultSelector()
    live, c = {}, {"connects": 0, "closed": 0, "refused": 0, "bytes": 0}
    start = last_report = last_read = time.time()
    budget = 0.0
    prev = start

    def drop(s, kind):
        live.pop(s, None)
        try:
            sel.unregister(s)
        except KeyError:
            pass
        s.close()
        c[kind] += 1

    while time.time() < start + seconds:
        now = time.time()
        budget = min(rate, budget + (now - prev) * rate)
        prev = now
        while len(live) < count and budget >= 1:
            budget -= 1
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            s.setblocking(False)
            s.connect_ex((host, port))
            sel.register(s, selectors.EVENT_WRITE)
            live[s] = False
        for key, _ in sel.select(0.02):
            s = key.fileobj
            if s.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR):
                drop(s, "refused")
                continue
            sel.unregister(s)
            live[s] = True
            c["connects"] += 1
        if now - last_read >= 1:
            last_read = now
            for s in [s for s, up in live.items() if up]:
                try:
                    d = s.recv(per_s)
                except BlockingIOError:
                    continue
                except OSError:
                    d = b""
                if d:
                    c["bytes"] += len(d)
                else:
                    drop(s, "closed")
        if now - last_report >= 2:
            last_report = now
            print(json.dumps({"ts": int(now * 1000), "open": sum(live.values()), **c}), flush=True)


if sys.argv[1] == "serve":
    asyncio.run(serve(int(sys.argv[2])))
else:
    read(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5]),
         float(sys.argv[6]) if len(sys.argv) > 6 else 500.0, int(sys.argv[7]) if len(sys.argv) > 7 else 1024)
