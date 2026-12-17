"""SQLite storage: request captures, raw connections, lockouts, sessions,
and per-IP location and AbuseIPDB results."""

from __future__ import annotations

import ipaddress
import json
import os
import sqlite3
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Tuple

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS requests (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    listener TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER,
    method TEXT,
    path TEXT,
    query TEXT,
    route TEXT,
    http_version TEXT,
    host TEXT,
    host_kind TEXT,
    user_agent TEXT,
    ua_class TEXT,
    ua_family TEXT,
    headers_json TEXT,
    header_order_hash TEXT,
    content_length TEXT,
    body_read INTEGER,
    body_sha256 TEXT,
    body_sample BLOB,
    status INTEGER,
    resp_bytes INTEGER,
    latency_ms REAL,
    auth TEXT,
    attempted_user TEXT,
    canary TEXT,
    tls_version TEXT,
    tls_cipher TEXT,
    ja3 TEXT,
    ja3_hash TEXT,
    ja4 TEXT,
    sni TEXT,
    alpn TEXT,
    tls_offered TEXT,
    operator INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS requests_ts ON requests(ts);
CREATE INDEX IF NOT EXISTS requests_ip ON requests(src_ip);
CREATE TABLE IF NOT EXISTS connections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL NOT NULL,
    listener TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    src_port INTEGER,
    kind TEXT NOT NULL,
    detail TEXT,
    first_bytes BLOB,
    ja3_hash TEXT,
    ja4 TEXT,
    sni TEXT
);
CREATE INDEX IF NOT EXISTS connections_ts ON connections(ts);
CREATE TABLE IF NOT EXISTS failures (
    scope TEXT NOT NULL,
    subject TEXT NOT NULL,
    ts REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS failures_idx ON failures(scope, subject, ts);
CREATE TABLE IF NOT EXISTS lockouts (
    scope TEXT NOT NULL,
    subject TEXT NOT NULL,
    until REAL NOT NULL,
    PRIMARY KEY (scope, subject)
);
CREATE TABLE IF NOT EXISTS sessions (
    token_hash TEXT PRIMARY KEY,
    src_ip TEXT NOT NULL,
    created REAL NOT NULL,
    last_seen REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS meta (
    k TEXT PRIMARY KEY,
    v TEXT
);
CREATE TABLE IF NOT EXISTS ip_geo (
    ip TEXT PRIMARY KEY,
    country_code TEXT,
    country_name TEXT,
    city TEXT,
    lat REAL,
    lon REAL,
    asn INTEGER,
    as_org TEXT,
    looked_up REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS ip_intel (
    ip TEXT PRIMARY KEY,
    score INTEGER,
    total_reports INTEGER,
    distinct_users INTEGER,
    last_reported TEXT,
    isp TEXT,
    usage_type TEXT,
    domain TEXT,
    country_code TEXT,
    is_tor INTEGER,
    is_whitelisted INTEGER,
    checked_at REAL NOT NULL
);
"""

REQUEST_COLUMNS = [
    "ts", "listener", "src_ip", "src_port", "method", "path", "query", "route",
    "http_version", "host", "host_kind", "user_agent", "ua_class", "ua_family",
    "headers_json", "header_order_hash", "content_length", "body_read", "body_sha256",
    "body_sample", "status", "resp_bytes", "latency_ms", "auth", "attempted_user",
    "canary", "tls_version", "tls_cipher", "ja3", "ja3_hash", "ja4", "sni", "alpn",
    "tls_offered", "operator",
]
CONNECTION_COLUMNS = ["ts", "listener", "src_ip", "src_port", "kind", "detail",
                      "first_bytes", "ja3_hash", "ja4", "sni"]
GEO_COLUMNS = ["country_code", "country_name", "city", "lat", "lon", "asn", "as_org"]
INTEL_COLUMNS = ["score", "total_reports", "distinct_users", "last_reported", "isp",
                 "usage_type", "domain", "country_code", "is_tor", "is_whitelisted", "checked_at"]
# Exported as latin-1 text by row_to_export; bytes again on import.
_BLOB_COLUMNS = ("body_sample", "first_bytes")


def public_ip(ip: Optional[str]) -> Optional[str]:
    """The address in canonical form when it is globally routable, else None.
    IPv4-mapped IPv6 (::ffff:a.b.c.d) is treated as its IPv4 form."""
    try:
        addr = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr) if addr.is_global else None


class Store:
    """Thread-safe wrapper over one SQLite connection (WAL mode)."""

    def __init__(self, path: str) -> None:
        self.path = path
        if path != ":memory:":
            os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        self._db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._lock = threading.Lock()
        with self._lock:
            if path != ":memory:":
                self._db.execute("PRAGMA journal_mode=WAL")
            self._db.execute("PRAGMA synchronous=NORMAL")
            self._db.executescript(SCHEMA_SQL)
            cols = {r["name"] for r in self._db.execute("PRAGMA table_info(requests)")}
            if "operator" not in cols:  # databases from before 1.1
                self._db.execute("ALTER TABLE requests ADD COLUMN operator INTEGER NOT NULL DEFAULT 0")
        if path != ":memory:":
            try:
                os.chmod(path, 0o600)
            except OSError:  # pragma: no cover - Windows dev boxes
                pass

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _exec(self, sql: str, args: Tuple[Any, ...] = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, args)

    def _query(self, sql: str, args: Tuple[Any, ...] = ()) -> List[sqlite3.Row]:
        with self._lock:
            return list(self._db.execute(sql, args))

    # -- captures -----------------------------------------------------------
    def add_request(self, row: Dict[str, Any]) -> int:
        row = dict(row, operator=1 if row.get("operator") else 0)
        vals = tuple(row.get(c) for c in REQUEST_COLUMNS)
        sql = "INSERT INTO requests ({}) VALUES ({})".format(
            ",".join(REQUEST_COLUMNS), ",".join("?" * len(REQUEST_COLUMNS)))
        return int(self._exec(sql, vals).lastrowid)

    def add_connection(self, row: Dict[str, Any]) -> int:
        vals = tuple(row.get(c) for c in CONNECTION_COLUMNS)
        sql = "INSERT INTO connections ({}) VALUES ({})".format(
            ",".join(CONNECTION_COLUMNS), ",".join("?" * len(CONNECTION_COLUMNS)))
        return int(self._exec(sql, vals).lastrowid)

    def import_request(self, row: Dict[str, Any]) -> int:
        """Insert one exported request (a row_to_export dict, as found in
        captures/*.jsonl.gz) under a new id. Returns the new id."""
        return self.add_request(_from_export(row))

    def import_connection(self, row: Dict[str, Any]) -> int:
        """Insert one exported connection under a new id. Returns the new id."""
        return self.add_connection(_from_export(row))

    def request_count(self) -> int:
        return int(self._query("SELECT COUNT(*) AS n FROM requests")[0]["n"])

    def query(self, sql: str, args: Tuple[Any, ...] = ()) -> List[Dict[str, Any]]:
        """Rows as dicts. For read-only use by the console."""
        return [dict(r) for r in self._query(sql, tuple(args))]

    def requests_after(self, last_id: int, limit: int = 5000) -> List[Dict[str, Any]]:
        rows = self._query("SELECT * FROM requests WHERE id > ? ORDER BY id LIMIT ?",
                           (last_id, limit))
        return [dict(r) for r in rows]

    def connections_after(self, last_id: int, limit: int = 5000) -> List[Dict[str, Any]]:
        rows = self._query("SELECT * FROM connections WHERE id > ? ORDER BY id LIMIT ?",
                           (last_id, limit))
        return [dict(r) for r in rows]

    def get_meta(self, k: str, default: Optional[str] = None) -> Optional[str]:
        rows = self._query("SELECT v FROM meta WHERE k = ?", (k,))
        return rows[0]["v"] if rows else default

    def set_meta(self, k: str, v: str) -> None:
        self._exec("INSERT INTO meta(k, v) VALUES(?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v",
                   (k, v))

    def prune(self, max_age_s: float, max_rows: int, now: Optional[float] = None) -> None:
        now = time.time() if now is None else now
        cutoff = now - max_age_s
        with self._lock:
            for table in ("requests", "connections"):
                self._db.execute(f"DELETE FROM {table} WHERE ts < ?", (cutoff,))
                self._db.execute(
                    f"DELETE FROM {table} WHERE id <= (SELECT id FROM {table} "
                    f"ORDER BY id DESC LIMIT 1 OFFSET ?)", (max_rows,))
            self._db.execute("DELETE FROM failures WHERE ts < ?", (now - 86400,))
            self._db.execute("DELETE FROM lockouts WHERE until < ?", (now,))

    # -- location and AbuseIPDB results -------------------------------------
    def upsert_geo(self, ip: str, rec: Dict[str, Any], now: float) -> None:
        cols = ["ip"] + GEO_COLUMNS + ["looked_up"]
        vals = [ip] + [rec.get(c) for c in GEO_COLUMNS] + [now]
        self._exec("INSERT OR REPLACE INTO ip_geo ({}) VALUES ({})".format(
            ",".join(cols), ",".join("?" * len(cols))), tuple(vals))

    def ips_missing_geo(self, limit: int) -> List[str]:
        """Public source IPs (canonical form, newest first) with no ip_geo row."""
        rows = self._query("SELECT src_ip FROM requests GROUP BY src_ip ORDER BY MAX(ts) DESC")
        known = {r["ip"] for r in self._query("SELECT ip FROM ip_geo")}
        out: List[str] = []
        for r in rows:
            ip = public_ip(r["src_ip"])
            if ip and ip not in known:
                known.add(ip)
                out.append(ip)
                if len(out) >= limit:
                    break
        return out

    def upsert_intel(self, ip: str, rec: Dict[str, Any]) -> None:
        """rec carries INTEL_COLUMNS; checked_at (epoch seconds) is required."""
        cols = ["ip"] + INTEL_COLUMNS
        vals = [ip] + [rec.get(c) for c in INTEL_COLUMNS]
        self._exec("INSERT OR REPLACE INTO ip_intel ({}) VALUES ({})".format(
            ",".join(cols), ",".join("?" * len(cols))), tuple(vals))

    def ips_for_intel(self, since: float, fresh_after: float) -> List[Tuple[str, int]]:
        """[(ip, requests)] of public IPs seen since `since` (operator traffic
        excluded) with no intel result checked after `fresh_after`, busiest first."""
        rows = self._query("SELECT src_ip, COUNT(*) AS n FROM requests WHERE ts >= ? AND operator = 0 "
                           "GROUP BY src_ip", (since,))
        fresh = {r["ip"] for r in self._query("SELECT ip FROM ip_intel WHERE checked_at > ?",
                                              (fresh_after,))}
        counts: Dict[str, int] = {}
        for r in rows:
            ip = public_ip(r["src_ip"])
            if ip and ip not in fresh:
                counts[ip] = counts.get(ip, 0) + int(r["n"])
        return sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))

    # -- operator console statistics --------------------------------------
    def stats(self, since: float) -> Dict[str, Any]:
        def top(col: str, n: int = 10) -> List[Tuple[str, int]]:
            rows = self._query(
                f"SELECT {col} AS k, COUNT(*) AS n FROM requests WHERE ts >= ? "
                f"GROUP BY {col} ORDER BY n DESC LIMIT ?", (since, n))
            return [(r["k"] if r["k"] is not None else "", r["n"]) for r in rows]

        total = self._query("SELECT COUNT(*) AS n FROM requests WHERE ts >= ?", (since,))[0]["n"]
        ips = self._query("SELECT COUNT(DISTINCT src_ip) AS n FROM requests WHERE ts >= ?",
                          (since,))[0]["n"]
        conns = self._query("SELECT COUNT(*) AS n FROM connections WHERE ts >= ?", (since,))[0]["n"]
        return {
            "total": total, "distinct_ips": ips, "raw_connections": conns,
            "top_ips": top("src_ip"), "top_routes": top("route"), "top_paths": top("path"),
            "ua_classes": top("ua_class"), "ua_families": top("ua_family"),
            "ja4": top("ja4"), "statuses": top("status"),
        }

    def recent(self, limit: int = 100) -> List[Dict[str, Any]]:
        rows = self._query(
            "SELECT id, ts, listener, src_ip, src_port, method, path, query, status, "
            "user_agent, ua_class, ja4, auth, attempted_user, canary FROM requests "
            "ORDER BY id DESC LIMIT ?", (limit,))
        return [dict(r) for r in rows]

    # -- lockout and rate limiting ------------------------------------------
    def record_failure(self, scope: str, subject: str, now: Optional[float] = None) -> None:
        self._exec("INSERT INTO failures(scope, subject, ts) VALUES(?, ?, ?)",
                   (scope, subject, time.time() if now is None else now))

    def failures_since(self, scope: str, subject: str, since: float) -> int:
        return int(self._query(
            "SELECT COUNT(*) AS n FROM failures WHERE scope = ? AND subject = ? AND ts >= ?",
            (scope, subject, since))[0]["n"])

    def lock(self, scope: str, subject: str, until: float) -> None:
        self._exec("INSERT INTO lockouts(scope, subject, until) VALUES(?, ?, ?) "
                   "ON CONFLICT(scope, subject) DO UPDATE SET until = excluded.until",
                   (scope, subject, until))

    def locked_until(self, scope: str, subject: str) -> float:
        rows = self._query("SELECT until FROM lockouts WHERE scope = ? AND subject = ?",
                           (scope, subject))
        return float(rows[0]["until"]) if rows else 0.0

    def clear_failures(self, scope: str, subject: str) -> None:
        self._exec("DELETE FROM failures WHERE scope = ? AND subject = ?", (scope, subject))

    # -- sessions -------------------------------------------------------------
    def add_session(self, token_hash: str, src_ip: str, now: float) -> None:
        self._exec("INSERT INTO sessions(token_hash, src_ip, created, last_seen) VALUES(?,?,?,?)",
                   (token_hash, src_ip, now, now))

    def get_session(self, token_hash: str) -> Optional[Dict[str, Any]]:
        rows = self._query("SELECT * FROM sessions WHERE token_hash = ?", (token_hash,))
        return dict(rows[0]) if rows else None

    def touch_session(self, token_hash: str, now: float) -> None:
        self._exec("UPDATE sessions SET last_seen = ? WHERE token_hash = ?", (now, token_hash))

    def delete_session(self, token_hash: str) -> None:
        self._exec("DELETE FROM sessions WHERE token_hash = ?", (token_hash,))

    def delete_expired_sessions(self, idle_s: float, absolute_s: float, now: float) -> None:
        self._exec("DELETE FROM sessions WHERE last_seen < ? OR created < ?",
                   (now - idle_s, now - absolute_s))


def _from_export(row: Dict[str, Any]) -> Dict[str, Any]:
    """Inverse of row_to_export: headers back to headers_json, latin-1 text
    back to bytes. The id and record_kind are dropped."""
    out = {k: v for k, v in row.items() if k not in ("id", "record_kind", "headers")}
    if "headers" in row:
        out["headers_json"] = json.dumps(row["headers"], ensure_ascii=False, separators=(",", ":"))
    for k in _BLOB_COLUMNS:
        if isinstance(out.get(k), str):
            out[k] = out[k].encode("latin-1")
    return out


def row_to_export(row: Dict[str, Any]) -> Dict[str, Any]:
    """JSON-safe copy of a row (bytes become latin-1 text plus a flag)."""
    out: Dict[str, Any] = {}
    for k, v in row.items():
        if isinstance(v, (bytes, bytearray)):
            out[k] = bytes(v).decode("latin-1")
        elif k == "headers_json" and v:
            try:
                out["headers"] = json.loads(v)
            except ValueError:
                out[k] = v
            continue
        else:
            out[k] = v
    return out


def export_lines(rows: Iterable[Dict[str, Any]], kind: str) -> List[str]:
    return [json.dumps(dict(row_to_export(r), record_kind=kind), ensure_ascii=False,
                       separators=(",", ":")) for r in rows]
