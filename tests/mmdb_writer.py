"""Minimal MMDB writer, used only to build test fixtures (not shipped)."""

from __future__ import annotations

import ipaddress
import struct
from typing import Any, Dict, List, Tuple

MARKER = b"\xab\xcd\xefMaxMind.com"


def _ctrl(typ: int, size: int) -> bytes:
    if size < 29:
        extra = b""
        sbits = size
    elif size < 285:
        sbits, extra = 29, bytes([size - 29])
    elif size < 65821:
        sbits, extra = 30, (size - 285).to_bytes(2, "big")
    else:
        sbits, extra = 31, (size - 65821).to_bytes(3, "big")
    if typ <= 7:
        return bytes([(typ << 5) | sbits]) + extra
    return bytes([sbits, typ - 7]) + extra


def _pointer(off: int) -> bytes:
    if off < 2048:
        return bytes([0x20 | (off >> 8), off & 0xFF])
    if off < 2048 + 524288:
        v = off - 2048
        return bytes([0x28 | (v >> 16)]) + (v & 0xFFFF).to_bytes(2, "big")
    v = off - 526336
    return bytes([0x30 | (v >> 24)]) + (v & 0xFFFFFF).to_bytes(3, "big")


class _Data:
    def __init__(self) -> None:
        self.buf = bytearray()
        self.strings: Dict[str, int] = {}

    def put(self, value: Any) -> None:
        if isinstance(value, bool):
            self.buf += _ctrl(14, 1 if value else 0)
        elif isinstance(value, str):
            if value in self.strings and len(value) > 1:
                self.buf += _pointer(self.strings[value])
                return
            self.strings[value] = len(self.buf)
            raw = value.encode("utf-8")
            self.buf += _ctrl(2, len(raw)) + raw
        elif isinstance(value, float):
            self.buf += _ctrl(3, 8) + struct.pack(">d", value)
        elif isinstance(value, int):
            if value < 0:
                self.buf += _ctrl(8, 4) + struct.pack(">i", value)
            elif value < 2 ** 16:
                n = max(1, (value.bit_length() + 7) // 8) if value else 0
                self.buf += _ctrl(5, n) + value.to_bytes(n, "big")
            elif value < 2 ** 32:
                n = (value.bit_length() + 7) // 8
                self.buf += _ctrl(6, n) + value.to_bytes(n, "big")
            else:
                n = (value.bit_length() + 7) // 8
                self.buf += _ctrl(9, n) + value.to_bytes(n, "big")
        elif isinstance(value, dict):
            self.buf += _ctrl(7, len(value))
            for k, v in value.items():
                self.put(k)
                self.put(v)
        elif isinstance(value, list):
            self.buf += _ctrl(11, len(value))
            for v in value:
                self.put(v)
        else:
            raise TypeError(type(value))


def build(networks: List[Tuple[str, Dict[str, Any]]], record_size: int = 24,
          ip_version: int = 6, database_type: str = "Test") -> bytes:
    """Return the bytes of an MMDB file holding `networks` (CIDR string, record dict).

    IPv4 networks go to ::/96 of an IPv6 tree (ip_version 6) or the root of an
    IPv4 tree (ip_version 4).
    """
    nodes: List[List[Any]] = [[None, None]]
    data = _Data()
    for cidr, rec in networks:
        net = ipaddress.ip_network(cidr)
        if net.version == 4 and ip_version == 6:
            bits = [0] * 96
        else:
            bits = []
        value = int(net.network_address)
        width = 32 if net.version == 4 else 128
        bits += [(value >> (width - 1 - i)) & 1 for i in range(net.prefixlen)]
        offset = len(data.buf)
        data.put(rec)
        idx = 0
        for i, b in enumerate(bits):
            if i == len(bits) - 1:
                nodes[idx][b] = ("d", offset)
            else:
                nxt = nodes[idx][b]
                if not isinstance(nxt, tuple) or nxt[0] != "n":
                    nodes.append([None, None])
                    nxt = ("n", len(nodes) - 1)
                    nodes[idx][b] = nxt
                idx = nxt[1]
    count = len(nodes)

    def val(ref: Any) -> int:
        if ref is None:
            return count
        return ref[1] if ref[0] == "n" else count + 16 + ref[1]

    tree = bytearray()
    for left, right in nodes:
        l, r = val(left), val(right)
        if record_size == 24:
            tree += l.to_bytes(3, "big") + r.to_bytes(3, "big")
        elif record_size == 28:
            tree += (l & 0xFFFFFF).to_bytes(3, "big")
            tree += bytes([((l >> 24) << 4) | (r >> 24)])
            tree += (r & 0xFFFFFF).to_bytes(3, "big")
        else:
            tree += l.to_bytes(4, "big") + r.to_bytes(4, "big")

    meta = _Data()
    meta.put({
        "binary_format_major_version": 2,
        "binary_format_minor_version": 0,
        "build_epoch": 1700000000,
        "database_type": database_type,
        "description": {"en": "test"},
        "ip_version": ip_version,
        "languages": ["en"],
        "node_count": count,
        "record_size": record_size,
    })
    return bytes(tree) + b"\x00" * 16 + bytes(data.buf) + MARKER + bytes(meta.buf)
