"""Checks on the sensor's own records, before they count as data.

check_record() returns the reasons a stored row must not be reported; an
empty list means it passed. The row keeps its reasons in the "held" column
and the console shows them. Held rows still go to the operator's own bucket,
with one exception: a row that contains a known test password is not
exported at all (PRIVATE). Standard library only.
"""

from __future__ import annotations

import collections
import hashlib
import ipaddress
import json
import re
import secrets
import threading
from typing import Any, Deque, Dict, Iterable, List, Mapping, Optional, Tuple

from .masking import EMAIL_RE

MAX_FUTURE_S = 300.0
MAX_AGE_S = 86400.0
PRIVATE = "test_password"
SESSION_GAP_S = 1800.0
SESSION_MAX = 20000

_TYPES: Dict[str, Any] = {
    "ts": (int, float), "listener": str, "src_ip": str, "status": int, "auth": str, "route": str,
    "headers_json": str, "session_id": str, "rules_json": str, "rules_version": str,
}
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def record_hash(row: Mapping[str, Any]) -> str:
    """Identity of one record, taken after masking."""
    parts = [str(row.get(k) or "") for k in ("ts", "listener", "src_ip", "src_port", "method", "path", "query",
                                              "headers_json", "body_sha256")]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8", "replace")).hexdigest()


def public_source(ip: Any) -> bool:
    try:
        addr = ipaddress.ip_address(str(ip))
    except ValueError:
        return False
    mapped = getattr(addr, "ipv4_mapped", None)
    return (mapped or addr).is_global and not (mapped or addr).is_multicast


class Seen:
    """The last few thousand record hashes, to spot a repeated record."""

    def __init__(self, size: int = 20000) -> None:
        self._order: Deque[str] = collections.deque()
        self._set: set = set()
        self._size = size
        self._lock = threading.Lock()

    def add(self, h: str) -> bool:
        """False when h was already there."""
        with self._lock:
            if h in self._set:
                return False
            self._set.add(h)
            self._order.append(h)
            if len(self._order) > self._size:
                self._set.discard(self._order.popleft())
            return True


def check_record(row: Mapping[str, Any], rules: Any, now: float, seen: Optional[Seen] = None,
                 test_passwords: Iterable[str] = ()) -> List[str]:
    bad: List[str] = []
    for col, kind in _TYPES.items():
        v = row.get(col)
        if not isinstance(v, kind) or isinstance(v, bool):
            bad.append("schema")
            break
    else:
        if not 100 <= row["status"] <= 599 or (row.get("body_sha256") and not _HEX64_RE.match(row["body_sha256"])):
            bad.append("schema")
    if not public_source(row.get("src_ip")):
        bad.append("source_address")
    if not row.get("src_port"):
        bad.append("connection")
    ts = row.get("ts")
    if not isinstance(ts, (int, float)) or not now - MAX_AGE_S <= ts <= now + MAX_FUTURE_S:
        bad.append("time")
    if seen is not None and not seen.add(record_hash(row)):
        bad.append("duplicate")
    try:
        if json.loads(row.get("rules_json") or "[]") != rules.match(row):
            bad.append("rule_rerun")
    except ValueError:
        bad.append("rule_rerun")
    m = EMAIL_RE.search(str(row.get("attempted_user") or ""))
    if m:
        bad.append("email")
    if contains_any(row, test_passwords):
        bad.append(PRIVATE)
    return bad


def contains_any(row: Mapping[str, Any], needles: Iterable[str]) -> bool:
    needles = [n for n in needles if n]
    if not needles:
        return False
    hay = "\x1f".join(v.decode("latin-1") if isinstance(v, (bytes, bytearray)) else str(v)
                      for v in row.values() if v is not None)
    return any(n in hay for n in needles)


class Sessions:
    """Groups web requests into sessions by source address, client
    fingerprint and time: 30 quiet minutes start a new one."""

    def __init__(self, gap_s: float = SESSION_GAP_S) -> None:
        self._gap = gap_s
        self._open: "collections.OrderedDict[Tuple[str, str], Tuple[str, float]]" = collections.OrderedDict()
        self._lock = threading.Lock()

    def id_for(self, src_ip: str, fingerprint: str, ts: float) -> str:
        key = (src_ip, fingerprint)
        with self._lock:
            sid, last = self._open.pop(key, ("", 0.0))
            if not sid or ts - last > self._gap:
                sid = secrets.token_hex(8)
            self._open[key] = (sid, max(ts, last))
            if len(self._open) > SESSION_MAX:
                self._open.popitem(last=False)
            return sid
