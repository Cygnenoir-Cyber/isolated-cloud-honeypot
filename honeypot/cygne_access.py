"""cygne.access/1 records, files and S3 keys.

An independent implementation of the open access log format described in
schemas/cygne-access-1.json: one CloudTrail-style record per HTTP request,
batched into gzip {"Records": [...]} files under
cygne-app-logs/AWSLogs/<acct>/CloudTrail/<region>/YYYY/MM/DD/.
"""

from __future__ import annotations

import datetime as dt
import gzip
import json
import re
import secrets
import string
import threading
import time
import uuid
from typing import Any, Callable, Dict, List, Mapping, Optional
from urllib.parse import unquote_plus

SCHEMA = "cygne.access/1"
EVENT_SOURCE = "access.cygne"
EVENT_TYPE = "CygneAppAccess"
EVENT_VERSION = "1.08"
KEY_PREFIX = "cygne-app-logs"
REDACTED = "REDACTED"
MAX_RECORD_BYTES = 64 * 1024

TARGET_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,62}$")
ACCOUNT_RE = re.compile(r"^\d{12}$")
REGION_RE = re.compile(r"^[a-z0-9-]+$")
METHOD_RE = re.compile(r"^[A-Z]{1,16}$")
KEY_RE = re.compile(
    r"^cygne-app-logs/AWSLogs/\d{12}/CloudTrail/[a-z0-9-]+/\d{4}/\d{2}/\d{2}/"
    r"\d{12}_CloudTrail_[a-z0-9-]+_\d{8}T\d{4}Z_[A-Za-z0-9]{16}\.json\.gz$"
)

AUTH_VALUES = ("ok", "none", "failed", "forged")
DST_VALUES = ("auth", "identity", "config", "export", "read", "write")
CLIENT_KINDS = ("browser", "mobile", "service", "integration", "cli")

# Query parameter names whose values never leave the box in clear.
SENSITIVE_PARAM_RE = re.compile(
    r"(token|secret|passw|pwd|api[_-]?key|apikey|access[_-]?key|credential|"
    r"signature|session|cookie|auth|bearer|jwt|otp|saml|assertion)"
    r"|^(key|sig|code|state|nonce|ticket|pin|x-amz-signature|"
    r"x-amz-security-token|x-amz-credential)$",
    re.IGNORECASE,
)

LIMITS = {"route": 2048, "path": 4096, "query": 4096, "user_agent": 1024,
          "user": 256, "actor": 256, "tag_value": 256, "client_name": 128}

# Base-62 in ASCII order, so encoded numbers sort like the numbers.
_B62 = string.digits + string.ascii_uppercase + string.ascii_lowercase


def _utc(now: Optional[float] = None) -> dt.datetime:
    return dt.datetime.fromtimestamp(time.time() if now is None else now, dt.timezone.utc)


def _clip(value: Optional[str], limit: int) -> Optional[str]:
    if value is None:
        return None
    value = str(value)
    return value[:limit]


def redact_query(query: Optional[str]) -> Optional[str]:
    """Replace the value of every token-like parameter with REDACTED."""
    if not query:
        return None
    query = query.lstrip("?")
    out = []
    for part in query.split("&"):
        if not part:
            continue
        name = part.partition("=")[0]
        try:
            decoded = unquote_plus(name)
        except Exception:  # pragma: no cover - unquote_plus does not raise on str
            decoded = name
        out.append(name + "=" + REDACTED if SENSITIVE_PARAM_RE.search(decoded) else part)
    return "&".join(out) or None


def record(
    *,
    target: str,
    method: str,
    route: str,
    status: int,
    source_ip: str,
    account: str,
    region: str,
    path: Optional[str] = None,
    query: Optional[str] = None,
    user_agent: Optional[str] = None,
    env: Optional[str] = None,
    latency_ms: Optional[float] = None,
    response_bytes: Optional[int] = None,
    user: Optional[str] = None,
    auth: Optional[str] = None,
    actor: Optional[str] = None,
    client: Optional[Mapping[str, Any]] = None,
    dst: Optional[str] = None,
    tags: Optional[Mapping[str, str]] = None,
    event_time: Optional[float] = None,
    event_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Build one record. Raises ValueError when a field breaks the format."""
    if not TARGET_RE.match(target or ""):
        raise ValueError("bad target")
    if not METHOD_RE.match(method or ""):
        raise ValueError("bad method")
    if not route:
        raise ValueError("route is required")
    if isinstance(status, bool) or not isinstance(status, int) or not 100 <= status <= 599:
        raise ValueError("bad status")
    if not ACCOUNT_RE.match(str(account)):
        raise ValueError("bad account")
    if not REGION_RE.match(str(region)):
        raise ValueError("bad region")
    if not source_ip:
        raise ValueError("source_ip is required")
    if auth is not None and auth not in AUTH_VALUES:
        raise ValueError("bad auth")
    if dst is not None and dst not in DST_VALUES:
        raise ValueError("bad dst")

    route = _clip(route, LIMITS["route"]) or "/"
    cy: Dict[str, Any] = {
        "schema": SCHEMA,
        "target": target,
        "surface": "app_api",
        "env": _clip(env, 64) if env else None,
        "method": method,
        "route": route,
        "path": _clip(path, LIMITS["path"]) if path else None,
        "query": _clip(redact_query(query), LIMITS["query"]),
        "status": status,
        "latency_ms": round(max(0.0, float(latency_ms)), 1) if latency_ms is not None else None,
        "bytes": int(response_bytes) if response_bytes is not None and response_bytes >= 0 else None,
        "user": _clip(user, LIMITS["user"]) if user else None,
        "auth": auth,
        "actor": _clip(actor, LIMITS["actor"]) if actor else None,
        "dst": dst,
    }
    if client:
        c: Dict[str, Any] = {}
        if client.get("first_party") is not None:
            c["first_party"] = bool(client["first_party"])
        if client.get("name"):
            c["name"] = _clip(str(client["name"]), LIMITS["client_name"])
        if client.get("kind") is not None:
            if client["kind"] not in CLIENT_KINDS:
                raise ValueError("bad client.kind")
            c["kind"] = client["kind"]
        if c:
            cy["client"] = c
    if tags:
        clean = {}
        for k, v in list(tags.items())[:32]:
            if v is None:
                continue
            clean[str(k)[:64]] = _clip(str(v), LIMITS["tag_value"])
        if clean:
            cy["tags"] = clean
    cy = {k: v for k, v in cy.items() if v is not None}

    rec: Dict[str, Any] = {
        "eventVersion": EVENT_VERSION,
        "eventTime": _utc(event_time).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventSource": EVENT_SOURCE,
        "eventName": method + " " + route,
        "eventType": EVENT_TYPE,
        "eventID": event_id or str(uuid.uuid4()),
        "sourceIPAddress": _clip(source_ip, 64),
        "recipientAccountId": str(account),
        "awsRegion": str(region),
    }
    if user_agent:
        rec["userAgent"] = _clip(user_agent, LIMITS["user_agent"])
    if status >= 400:
        rec["errorCode"] = str(status)
    rec["additionalEventData"] = {"cygne": cy}
    return rec


def restamp(rec: Dict[str, Any], account: str, region: str) -> Dict[str, Any]:
    """A copy of rec for another destination account and region."""
    out = dict(rec)
    out["recipientAccountId"] = account
    out["awsRegion"] = region
    return out


def sortable_suffix(now: float) -> str:
    """16 characters [A-Za-z0-9]: millisecond-in-minute (3 chars) + 13 random.

    Keys written in the same minute then sort in upload order.
    """
    ms = int((now % 60) * 1000)  # 0..59999 < 62**3
    head = _B62[ms // 3844] + _B62[(ms // 62) % 62] + _B62[ms % 62]
    return head + "".join(secrets.choice(_B62) for _ in range(13))


def object_key(account: str, region: str, now: Optional[float] = None) -> str:
    """The S3 key for a file uploaded now. Build it right before the upload."""
    if not ACCOUNT_RE.match(str(account)) or not REGION_RE.match(str(region)):
        raise ValueError("bad account or region")
    now = time.time() if now is None else now
    t = _utc(now)
    return (
        f"{KEY_PREFIX}/AWSLogs/{account}/CloudTrail/{region}/{t:%Y}/{t:%m}/{t:%d}/"
        f"{account}_CloudTrail_{region}_{t:%Y%m%dT%H%M}Z_{sortable_suffix(now)}.json.gz"
    )


def encode_file(lines: List[str]) -> bytes:
    """gzip of {"Records": [...]} from already serialized records."""
    return gzip.compress(('{"Records":[' + ",".join(lines) + "]}").encode("utf-8"))


# A sink receives (key, gzip body). It raises on failure.
Sink = Callable[[str, bytes], None]


class Destination:
    """One place files go: an account/region stamp, a key builder and a sink."""

    def __init__(self, name: str, account: str, region: str, sink: Sink,
                 key_fn: Optional[Callable[[str, str, float], str]] = None) -> None:
        if not ACCOUNT_RE.match(str(account)) or not REGION_RE.match(str(region)):
            raise ValueError("bad account or region for destination " + name)
        self.name = name
        self.account = str(account)
        self.region = str(region)
        self.sink = sink
        self.key_fn = key_fn or object_key


class Batcher:
    """Buffers records and writes one file per destination per interval.

    Never writes twice to one destination in the same UTC minute. The request
    path only appends under a lock; gzip and upload run on the flush thread.
    """

    def __init__(self, destinations: List[Destination], *, interval: float = 60.0,
                 max_buffer_bytes: int = 8 * 1024 * 1024,
                 clock: Callable[[], float] = time.time,
                 on_error: Optional[Callable[[str, BaseException], None]] = None) -> None:
        if not 60.0 <= interval <= 300.0:
            raise ValueError("interval must be 60 to 300 seconds")
        self.destinations = destinations
        self.interval = interval
        self.max_buffer_bytes = max_buffer_bytes
        self.clock = clock
        self.on_error = on_error
        self.dropped = 0
        self.files_written = 0
        self._buf: List[Dict[str, Any]] = []
        self._size = 0
        self._first_at: Optional[float] = None
        self._pending: Dict[str, List[str]] = {d.name: [] for d in destinations}
        self._last_minute: Dict[str, str] = {}
        self._lock = threading.Lock()
        self._flush_lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None

    def add(self, rec: Dict[str, Any]) -> bool:
        n = len(json.dumps(rec, separators=(",", ":")).encode("utf-8"))
        if n >= MAX_RECORD_BYTES:
            self.dropped += 1
            return False
        with self._lock:
            if self._size + n > self.max_buffer_bytes:
                self.dropped += 1
                return False
            self._buf.append(rec)
            self._size += n
            if self._first_at is None:
                self._first_at = self.clock()
        return True

    def _due(self, now: float) -> bool:
        with self._lock:
            if self._buf and now - (self._first_at or now) >= self.interval:
                return True
        return any(self._pending.values())

    def flush(self, force: bool = False) -> List[str]:
        """Write what is due. Returns the keys written."""
        written: List[str] = []
        with self._flush_lock:
            now = self.clock()
            if not force and not self._due(now):
                return written
            with self._lock:
                recs, self._buf = self._buf, []
                self._size = 0
                self._first_at = None
            for d in self.destinations:
                self._pending[d.name].extend(
                    json.dumps(restamp(r, d.account, d.region), ensure_ascii=False,
                               separators=(",", ":")) for r in recs)
            for d in self.destinations:
                lines = self._pending[d.name]
                if not lines:
                    continue
                minute = _utc(now).strftime("%Y%m%dT%H%M")
                if self._last_minute.get(d.name) == minute and not force:
                    continue  # once per minute per destination; retry next tick
                if self._last_minute.get(d.name) == minute and force:
                    # On shutdown wait for the next minute rather than collide.
                    wait = 60.0 - (now % 60) + 0.05
                    time.sleep(min(wait, 61.0))
                    now = self.clock()
                    minute = _utc(now).strftime("%Y%m%dT%H%M")
                body = encode_file(lines)
                key = d.key_fn(d.account, d.region, now)
                try:
                    d.sink(key, body)
                except Exception as exc:  # keep lines for the next attempt
                    if len(lines) > 200000:
                        self.dropped += len(lines) - 200000
                        del lines[:-200000]
                    if self.on_error:
                        self.on_error(d.name, exc)
                    continue
                self._pending[d.name] = []
                self._last_minute[d.name] = minute
                self.files_written += 1
                written.append(key)
        return written

    def start(self, tick: float = 5.0) -> "Batcher":
        if self._thread is None:
            def loop() -> None:
                while not self._stop.wait(tick):
                    try:
                        self.flush()
                    except Exception as exc:  # pragma: no cover - defensive
                        if self.on_error:
                            self.on_error("batcher", exc)
            self._thread = threading.Thread(target=loop, name="cygne-batcher", daemon=True)
            self._thread.start()
        return self

    def close(self) -> List[str]:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=10)
            self._thread = None
        return self.flush(force=True)
