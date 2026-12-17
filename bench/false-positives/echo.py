"""Echo backend for the false-positive run: answers every request with 200 and a JSON summary of the request
(method, target, header names, body size). `/status/<code>` answers with that code.

Unlike scripts/ftw/echo.py it turns Nagle's algorithm off and writes each response in one piece, so a keep-alive
connection does not wait for a delayed ACK (about 40 ms per request) and a million requests finish in minutes.

Usage: python3 -I echo.py <port-file>
Binds 127.0.0.1 on a free port and writes the port number to <port-file>.
"""

import json
import re
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

STATUS = re.compile(r"^/status/([1-5][0-9][0-9])(?:[/?]|$)")


class Echo(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True
    wbufsize = -1

    def log_message(self, format, *args):
        pass

    def read_body(self):
        if "chunked" in self.headers.get("Transfer-Encoding", "").lower():
            total = 0
            while True:
                line = self.rfile.readline()
                size = int(line.split(b";")[0].strip() or b"0", 16)
                if size == 0:
                    while self.rfile.readline() not in (b"\r\n", b"\n", b""):
                        pass
                    return total
                total += len(self.rfile.read(size))
                self.rfile.readline()
        length = int(self.headers.get("Content-Length") or 0)
        return len(self.rfile.read(length)) if length > 0 else 0

    def handle_any(self):
        try:
            body_bytes = self.read_body()
        except ValueError:
            body_bytes = -1
        m = STATUS.match(self.path)
        status = int(m.group(1)) if m else 200
        payload = json.dumps(
            {
                "method": self.command,
                "target": self.path,
                "headers": sorted({k.lower() for k in self.headers.keys()}),
                "bodyBytes": body_bytes,
            }
        ).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def __getattr__(self, name):
        if name.startswith("do_"):
            return self.handle_any
        raise AttributeError(name)


class Server(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
            super().handle_error(request, client_address)


def main():
    server = Server(("127.0.0.1", 0), Echo)
    with open(sys.argv[1], "w") as f:
        f.write(str(server.server_address[1]))
    server.serve_forever()


if __name__ == "__main__":
    main()
