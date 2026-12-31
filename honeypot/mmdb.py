"""Minimal MaxMind DB (MMDB) reader, standard library only.

Implements the MaxMind DB file format 2.x: metadata marker, binary search tree
with 24, 28 and 32 bit records, IPv4 addresses inside an IPv6 tree at ::/96,
and the data section types (pointer, utf8 string, double, bytes, uint16, uint32,
map, int32, uint64, uint128, array, boolean, float). The file is opened with a
read-only mmap so a database of 100 MB or more is not loaded into memory.
"""

from __future__ import annotations

import ipaddress
import mmap
import struct
from typing import Any

from typing_extensions import Self

METADATA_MARKER = b"\xab\xcd\xefMaxMind.com"
DATA_SEPARATOR = 16
MAX_DEPTH = 64


class MmdbError(ValueError):
    pass


class _Decoder:
    def __init__(self, buf: Any, base: int) -> None:
        self.buf = buf
        self.base = base  # file offset of the first byte pointers are relative to

    def decode(self, offset: int, depth: int = 0) -> tuple[Any, int]:
        """Decode the value at `offset` (relative to base); return (value, next offset)."""
        if depth > MAX_DEPTH:
            raise MmdbError("data nesting too deep")
        buf = self.buf
        pos = self.base + offset
        if pos >= len(buf):
            raise MmdbError("data offset out of range")
        ctrl = buf[pos]
        pos += 1
        typ = ctrl >> 5
        if typ == 1:  # pointer
            ss = (ctrl >> 3) & 3
            vvv = ctrl & 7
            if ss == 0:
                ptr = (vvv << 8) | buf[pos]
                pos += 1
            elif ss == 1:
                ptr = ((vvv << 16) | int.from_bytes(buf[pos:pos + 2], "big")) + 2048
                pos += 2
            elif ss == 2:
                ptr = ((vvv << 24) | int.from_bytes(buf[pos:pos + 3], "big")) + 526336
                pos += 3
            else:
                ptr = int.from_bytes(buf[pos:pos + 4], "big")
                pos += 4
            value, _ = self.decode(ptr, depth + 1)
            return value, pos - self.base
        if typ == 0:  # extended type
            typ = 7 + buf[pos]
            pos += 1
        size = ctrl & 0x1F
        if size == 29:
            size = 29 + buf[pos]
            pos += 1
        elif size == 30:
            size = 285 + int.from_bytes(buf[pos:pos + 2], "big")
            pos += 2
        elif size == 31:
            size = 65821 + int.from_bytes(buf[pos:pos + 3], "big")
            pos += 3
        if typ == 14:  # boolean: value lives in the size field
            return size != 0, pos - self.base
        if typ == 7:  # map
            out: dict[Any, Any] = {}
            off = pos - self.base
            for _ in range(size):
                key, off = self.decode(off, depth + 1)
                val, off = self.decode(off, depth + 1)
                out[key] = val
            return out, off
        if typ == 11:  # array
            arr = []
            off = pos - self.base
            for _ in range(size):
                val, off = self.decode(off, depth + 1)
                arr.append(val)
            return arr, off
        raw = bytes(buf[pos:pos + size])
        if len(raw) != size:
            raise MmdbError("truncated data")
        end = pos + size - self.base
        if typ == 2:
            return raw.decode("utf-8", "replace"), end
        if typ == 3:
            if size != 8:
                raise MmdbError("bad double")
            return struct.unpack(">d", raw)[0], end
        if typ == 15:
            if size != 4:
                raise MmdbError("bad float")
            return struct.unpack(">f", raw)[0], end
        if typ == 4:
            return raw, end
        if typ in (5, 6, 9, 10):
            return int.from_bytes(raw, "big"), end
        if typ == 8:
            if size == 0:
                return 0, end
            if size < 4:
                return int.from_bytes(raw, "big"), end
            return int.from_bytes(raw, "big", signed=True), end
        raise MmdbError(f"unknown data type {typ}")


class Reader:
    def __init__(self, path: str) -> None:
        self._file = open(path, "rb")  # noqa: SIM115 - closed by close()  # pylint: disable=consider-using-with
        try:
            self._buf = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
        except (ValueError, OSError) as exc:
            self._file.close()
            raise MmdbError(f"cannot map {path} (empty file?)") from exc
        try:
            self._init()
        except Exception:
            self.close()
            raise

    def _init(self) -> None:
        buf = self._buf
        idx = buf.rfind(METADATA_MARKER)
        if idx < 0:
            raise MmdbError("not a MaxMind DB file")
        meta_start = idx + len(METADATA_MARKER)
        meta, _ = _Decoder(buf, meta_start).decode(0)
        if not isinstance(meta, dict):
            raise MmdbError("bad metadata")
        try:
            self.node_count = int(meta["node_count"])
            self.record_size = int(meta["record_size"])
            self.ip_version = int(meta["ip_version"])
        except KeyError as exc:
            raise MmdbError(f"metadata missing {exc}") from exc
        if self.record_size not in (24, 28, 32) or self.ip_version not in (4, 6):
            raise MmdbError("unsupported database")
        self.metadata = meta
        self._node_bytes = self.record_size // 4
        self._tree_size = self._node_bytes * self.node_count
        if self._tree_size + DATA_SEPARATOR > idx:
            raise MmdbError("search tree larger than file")
        self._decoder = _Decoder(buf, self._tree_size + DATA_SEPARATOR)
        self._v4_start: int | None = None

    def close(self) -> None:
        try:
            self._buf.close()
        finally:
            self._file.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def _record(self, node: int, bit: int) -> int:
        buf = self._buf
        base = node * self._node_bytes
        size = self.record_size
        if size == 24:
            off = base + bit * 3
            return int.from_bytes(buf[off:off + 3], "big")
        if size == 28:
            mid = buf[base + 3]
            if bit == 0:
                return ((mid & 0xF0) << 20) | int.from_bytes(buf[base:base + 3], "big")
            return ((mid & 0x0F) << 24) | int.from_bytes(buf[base + 4:base + 7], "big")
        off = base + bit * 4
        return int.from_bytes(buf[off:off + 4], "big")

    def _ipv4_start(self) -> int:
        if self._v4_start is None:
            node = 0
            if self.ip_version == 6:
                for _ in range(96):
                    if node >= self.node_count:
                        break
                    node = self._record(node, 0)
            self._v4_start = node
        return self._v4_start

    def get(self, ip: str) -> dict[str, Any] | None:
        """Return the record for `ip` or None. Raises ValueError for a bad address."""
        addr = ipaddress.ip_address(ip)
        if addr.version == 6 and addr.ipv4_mapped is not None:
            addr = addr.ipv4_mapped
        packed = addr.packed
        if addr.version == 6 and self.ip_version == 4:
            return None
        node = self._ipv4_start() if addr.version == 4 else 0
        bits = len(packed) * 8
        i = 0
        while i < bits and node < self.node_count:
            bit = (packed[i >> 3] >> (7 - (i & 7))) & 1
            node = self._record(node, bit)
            i += 1
        if node == self.node_count:
            return None
        if node < self.node_count:
            raise MmdbError("search tree did not end in data")
        offset = node - self.node_count - DATA_SEPARATOR
        if offset < 0:
            raise MmdbError("bad data pointer")
        value, _ = self._decoder.decode(offset)
        return value if isinstance(value, dict) else None
