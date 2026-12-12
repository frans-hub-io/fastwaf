import http from "node:http";
import crypto from "node:crypto";

const [mode, target, countArg] = process.argv.slice(2);

function frame(opcode, payload) {
  const len = payload.length;
  let head;
  if (len < 126) {
    head = Buffer.from([0x80 | opcode, len]);
  } else if (len < 65536) {
    head = Buffer.alloc(4);
    head[0] = 0x80 | opcode;
    head[1] = 126;
    head.writeUInt16BE(len, 2);
  } else {
    head = Buffer.alloc(10);
    head[0] = 0x80 | opcode;
    head[1] = 127;
    head.writeBigUInt64BE(BigInt(len), 2);
  }
  return Buffer.concat([head, payload]);
}

function serve(hostPort) {
  const [host, port] = hostPort.split(":");
  const server = http.createServer((req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("ok\n");
  });
  server.on("upgrade", (req, socket) => {
    const key = req.headers["sec-websocket-key"];
    if (!key || (req.headers.upgrade || "").toLowerCase() !== "websocket") {
      socket.destroy();
      return;
    }
    const accept = crypto.createHash("sha1").update(key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").digest("base64");
    socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`);
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      for (;;) {
        if (buf.length < 2) return;
        const opcode = buf[0] & 0x0f;
        const masked = (buf[1] & 0x80) !== 0;
        let len = buf[1] & 0x7f;
        let off = 2;
        if (len === 126) {
          if (buf.length < 4) return;
          len = buf.readUInt16BE(2);
          off = 4;
        } else if (len === 127) {
          if (buf.length < 10) return;
          len = Number(buf.readBigUInt64BE(2));
          off = 10;
        }
        const maskOff = off;
        if (masked) off += 4;
        if (buf.length < off + len) return;
        const payload = Buffer.from(buf.subarray(off, off + len));
        if (masked) for (let i = 0; i < len; i++) payload[i] ^= buf[maskOff + (i % 4)];
        buf = buf.subarray(off + len);
        if (opcode === 0x8) {
          socket.end(frame(0x8, Buffer.alloc(0)));
          return;
        }
        if (opcode === 0x9) socket.write(frame(0xa, payload));
        else if (opcode === 0x1 || opcode === 0x2) socket.write(frame(opcode, payload));
      }
    });
    socket.on("error", () => {});
  });
  server.listen(Number(port), host, () => console.log(`ws echo on ${hostPort}`));
}

async function client(url, count) {
  const started = Date.now();
  const result = { url, opened: false, echoed: 0, sent: 0, closeCode: null, error: null, openMs: null, totalMs: null };
  await new Promise((resolve) => {
    const ws = new WebSocket(url);
    const timer = setTimeout(() => {
      result.error = result.error || "timeout";
      try { ws.close(); } catch {}
      resolve();
    }, 5000);
    const messages = [];
    for (let i = 0; i < count; i++) messages.push(i === count - 1 ? `msg ${i} union select 1` : `msg ${i} ${"x".repeat(64)}`);
    ws.onopen = () => {
      result.opened = true;
      result.openMs = Date.now() - started;
      for (const m of messages) { ws.send(m); result.sent++; }
    };
    ws.onmessage = () => {
      result.echoed++;
      if (result.echoed === count) {
        result.totalMs = Date.now() - started;
        clearTimeout(timer);
        ws.close();
        resolve();
      }
    };
    ws.onerror = (e) => { result.error = String(e.message || e.type || "error"); };
    ws.onclose = (e) => { result.closeCode = e.code; clearTimeout(timer); resolve(); };
  });
  console.log(JSON.stringify(result));
}

if (mode === "server") serve(target);
else if (mode === "client") await client(target, Number(countArg || 10));
else {
  console.error("usage: ws.mjs server host:port | client ws://host:port/path count");
  process.exit(2);
}
