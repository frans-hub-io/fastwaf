"""Short connections whose client never reads the response, next to ordinary clients.

Usage: unread_close.py serve PORT
       unread_close.py leave HOST PORT RATE SECONDS
       unread_close.py ordinary HOST PORT COUNT SECONDS

serve answers a line "G" with SIZE bytes and closes, and sends any other line back. leave opens RATE connections per
second with a small receive buffer; each asks for the SIZE bytes, ends its own side and reads nothing, but stays open.
ordinary keeps COUNT connections that exchange a line every second, opens a closed one again, and downloads the SIZE
bytes on a new connection every second. leave and ordinary print one JSON line per 2 s.
"""

import asyncio
import json
import select
import socket
import sys
import time

SIZE = 50 * 1024


class Backend(asyncio.Protocol):
    def connection_made(self, transport):
        self.t = transport
        self.buf = b""

    def data_received(self, data):
        self.buf += data
        while b"\n" in self.buf:
            line, self.buf = self.buf.split(b"\n", 1)
            if line == b"G":
                self.t.write(b"z" * SIZE)
                self.t.close()
                return
            self.t.write(line + b"\n")


async def serve(port):
    server = await asyncio.get_running_loop().create_server(Backend, "0.0.0.0", port, backlog=4096)
    await server.serve_forever()


def leave(host, port, rate, seconds):
    ep = select.epoll()
    socks, new = {}, set()
    c = {"connects": 0, "refused": 0, "ended": 0}
    start = prev = report = time.time()
    budget = 0.0
    while time.time() < start + seconds:
        now = time.time()
        budget = min(rate, budget + (now - prev) * rate)
        prev = now
        while budget >= 1:
            budget -= 1
            s = socket.socket()
            s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
            s.setblocking(False)
            s.connect_ex((host, port))
            socks[s.fileno()] = s
            new.add(s.fileno())
            ep.register(s, select.EPOLLOUT)
        for fd, ev in ep.poll(0.02):
            s = socks[fd]
            if ev & (select.EPOLLERR | select.EPOLLHUP):
                ep.unregister(fd)
                del socks[fd]
                s.close()
                c["refused" if fd in new else "ended"] += 1
                new.discard(fd)
            elif fd in new:
                new.discard(fd)
                try:
                    s.send(b"G\n")
                    s.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                c["connects"] += 1
                ep.modify(fd, 0)
        if now - report >= 2:
            report = now
            print(json.dumps({"ts": int(now * 1000), "open": len(socks) - len(new), **c}), flush=True)


async def ordinary(host, port, count, seconds):
    c = {"open": 0, "closed": 0, "refused": 0, "lines": 0, "downloads": 0, "complete": 0, "slowest_ms": 0}
    end = time.time() + seconds

    async def talk(i):
        await asyncio.sleep(i * 0.01)
        while time.time() < end:
            try:
                r, w = await asyncio.wait_for(asyncio.open_connection(host, port), 5)
            except (OSError, asyncio.TimeoutError):
                c["refused"] += 1
                await asyncio.sleep(1)
                continue
            c["open"] += 1
            try:
                while time.time() < end:
                    w.write(b"line\n")
                    if await asyncio.wait_for(r.readline(), 10) != b"line\n":
                        raise ConnectionError
                    c["lines"] += 1
                    await asyncio.sleep(1)
            except (OSError, asyncio.TimeoutError):
                c["closed"] += 1
            c["open"] -= 1
            w.close()
            await asyncio.sleep(1)

    async def download():
        c["downloads"] += 1
        t = time.time()
        try:
            r, w = await asyncio.wait_for(asyncio.open_connection(host, port), 5)
            w.write(b"G\n")
            got = len(await asyncio.wait_for(r.read(-1), 10))
            w.close()
            c["complete"] += got == SIZE
        except (OSError, asyncio.TimeoutError):
            pass
        c["slowest_ms"] = max(c["slowest_ms"], int((time.time() - t) * 1000))

    async def report():
        while True:
            await asyncio.sleep(2)
            print(json.dumps({"ts": int(time.time() * 1000), **c}), flush=True)

    reporter = asyncio.create_task(report())
    tasks = [asyncio.create_task(talk(i)) for i in range(count)]
    while time.time() < end - 1:
        tasks.append(asyncio.create_task(download()))
        await asyncio.sleep(1)
    held = c["open"]
    await asyncio.gather(*tasks)
    reporter.cancel()
    print(json.dumps({"ts": int(time.time() * 1000), **c, "open": held}), flush=True)


if sys.argv[1] == "serve":
    asyncio.run(serve(int(sys.argv[2])))
elif sys.argv[1] == "leave":
    leave(sys.argv[2], int(sys.argv[3]), float(sys.argv[4]), float(sys.argv[5]))
else:
    asyncio.run(ordinary(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]), float(sys.argv[5])))
