# SPDX-License-Identifier: Apache-2.0
"""A small DNS TXT lookup (standard library only), used to check that a company really owns the
email domain it lists. It asks the system's resolvers (`/etc/resolv.conf`) or the ones given."""

from __future__ import annotations

import asyncio
import random
import socket
import struct

TXT = 16


class DnsError(Exception):
    """The lookup could not be done (no resolver answered)."""


def _resolvers() -> list[str]:
    found: list[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    found.append(parts[1])
    except OSError:
        pass
    return found or ["1.1.1.1", "8.8.8.8"]


def _encode_name(name: str) -> bytes:
    out = b""
    for label in name.rstrip(".").split("."):
        raw = label.encode("idna") if not label.isascii() else label.encode("ascii")
        if not 0 < len(raw) <= 63:
            raise DnsError("bad name")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _skip_name(data: bytes, pos: int) -> int:
    for _ in range(128):
        if pos >= len(data):
            raise DnsError("short answer")
        n = data[pos]
        if n == 0:
            return pos + 1
        if n & 0xC0 == 0xC0:
            return pos + 2
        pos += 1 + n
    raise DnsError("bad name")


def build_query(name: str, qid: int) -> bytes:
    return (
        struct.pack("!HHHHHH", qid, 0x0100, 1, 0, 0, 0)
        + _encode_name(name)
        + struct.pack("!HH", TXT, 1)
    )


def parse_txt(data: bytes, qid: int) -> tuple[list[str], bool]:
    """The TXT strings in an answer, and whether it was cut short (retry over TCP)."""
    if len(data) < 12:
        raise DnsError("short answer")
    rid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
    if rid != qid:
        raise DnsError("wrong id")
    truncated = bool(flags & 0x0200)
    rcode = flags & 0x000F
    if rcode == 3:  # no such name
        return [], False
    if rcode != 0:
        raise DnsError(f"rcode {rcode}")
    pos = 12
    for _ in range(qd):
        pos = _skip_name(data, pos) + 4
    out: list[str] = []
    for _ in range(an):
        pos = _skip_name(data, pos)
        if pos + 10 > len(data):
            raise DnsError("short answer")
        rtype, _cls, _ttl, rdlen = struct.unpack("!HHIH", data[pos : pos + 10])
        pos += 10
        end = pos + rdlen
        if end > len(data):
            raise DnsError("short answer")
        if rtype == TXT:
            chunks, i = [], pos
            while i < end:
                n = data[i]
                chunks.append(data[i + 1 : i + 1 + n])
                i += 1 + n
            out.append(b"".join(chunks).decode("utf-8", "replace"))
        pos = end
    return out, truncated


def _ask(server: str, query: bytes, qid: int, timeout: float) -> list[str]:
    family = socket.AF_INET6 if ":" in server else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(timeout)
        s.connect((server, 53))  # a connected socket drops replies from any other address
        s.send(query)
        data = s.recv(4096)
    records, truncated = parse_txt(data, qid)
    if not truncated:
        return records
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(timeout)
        s.connect((server, 53))
        s.sendall(struct.pack("!H", len(query)) + query)
        head = b""
        while len(head) < 2:
            chunk = s.recv(2 - len(head))
            if not chunk:
                raise DnsError("closed")
            head += chunk
        (size,) = struct.unpack("!H", head)
        body = b""
        while len(body) < size:
            chunk = s.recv(size - len(body))
            if not chunk:
                raise DnsError("closed")
            body += chunk
    return parse_txt(body, qid)[0]


def _lookup(name: str, servers: list[str], timeout: float) -> list[str]:
    qid = random.SystemRandom().randrange(0, 65536)
    query = build_query(name, qid)
    last: Exception | None = None
    for server in servers:
        try:
            return _ask(server, query, qid, timeout)
        except (OSError, DnsError) as e:
            last = e
    raise DnsError(str(last) if last else "no resolver")


async def txt_lookup(
    name: str, *, servers: list[str] | None = None, timeout: float = 3.0
) -> list[str]:
    """The TXT records of `name`. An empty list means there are none; `DnsError` means nobody
    could be asked (so the caller must not conclude that the record is gone)."""
    return await asyncio.to_thread(_lookup, name, servers or _resolvers(), timeout)
