"""Minimal raw MQTT 3.1.1 / 5 packets for the gate harness (no parsing beyond what the gates need)."""

import struct


def varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n:
            b |= 0x80
        out.append(b)
        if not n:
            return bytes(out)


def s(text: str) -> bytes:
    b = text.encode()
    return struct.pack("!H", len(b)) + b


def packet(first: int, body: bytes) -> bytes:
    return bytes([first]) + varint(len(body)) + body


def connect(client_id: str, keepalive: int = 0, v5: bool = False) -> bytes:
    level = 5 if v5 else 4
    body = s("MQTT") + bytes([level, 0x02]) + struct.pack("!H", keepalive)
    if v5:
        body += b"\x00"
    body += s(client_id)
    return packet(0x10, body)


def subscribe(pid: int, topic: str, qos: int = 0, v5: bool = False) -> bytes:
    body = struct.pack("!H", pid) + (b"\x00" if v5 else b"") + s(topic) + bytes([qos])
    return packet(0x82, body)


def publish(topic: str, payload: bytes, v5: bool = False) -> bytes:
    return packet(0x30, s(topic) + (b"\x00" if v5 else b"") + payload)


def disconnect() -> bytes:
    return b"\xe0\x00"


async def read_packet(reader):
    """Returns (first_byte, body) or None at EOF."""
    h = await reader.read(1)
    if not h:
        return None
    mult, n = 1, 0
    while True:
        b = (await reader.readexactly(1))[0]
        n += (b & 0x7F) * mult
        if not b & 0x80:
            break
        mult *= 128
    body = await reader.readexactly(n) if n else b""
    return h[0], body
