"""Read-only queries behind the operator console and its internal JSON API.

Every statement goes through ``store.query(sql, args)`` with ``?`` parameters;
no value that came from a request is ever formatted into SQL text. Every
statement excludes requests made with an operator session (``operator = 1``).

IPv4-mapped IPv6 sources (``::ffff:203.0.113.7``, as a dual-stack socket
reports them) are treated as their IPv4 form: location and AbuseIPDB rows are
looked up under the IPv4 text, and an IP profile covers both spellings.
"""

from __future__ import annotations

import ipaddress
import math
import re
import time
from collections.abc import Mapping, Sequence
from typing import Any

RANGES: dict[str, int] = {"1h": 3600, "24h": 86400, "7d": 7 * 86400, "30d": 30 * 86400}
DEFAULT_RANGE = "24h"
UA_CLASSES = ("ai_crawler", "ai_agent", "scanner", "crawler", "script", "automation", "browser", "none",
              "unknown")
BANDS = ("high", "medium", "low", "unknown")
FILTER_KEYS = ("class", "status", "method", "band", "country")
MAX_ROWS = 200
BUCKETS = 12
TOP_N = 10
MAX_TEXT = 2048  # longest path, query or user agent returned to the console

_STATUS_RE = re.compile(r"\A[0-9]{3}\Z")
_METHOD_RE = re.compile(r"\A[A-Z]{3,7}\Z")
_COUNTRY_RE = re.compile(r"\A[A-Z]{2}\Z")

# The source address as location and intel rows are keyed: IPv4-mapped IPv6
# text becomes its IPv4 part. Constant SQL, no input.
_IP = "(CASE WHEN r.src_ip LIKE '::ffff:%.%' THEN substr(r.src_ip, 8) ELSE r.src_ip END)"
_GEO = "LEFT JOIN ip_geo g ON g.ip = " + _IP
_INTEL = "LEFT JOIN ip_intel i ON i.ip = " + _IP
_LOGIN = ("((r.route IN ('/login', '/api/v1/auth/login', '/admin') AND r.method = 'POST')"
          " OR (r.attempted_user IS NOT NULL AND r.attempted_user != ''))")
# Addresses the operator has used (requests made with a session, or a stored
# session), keyed like _IP. The sign-in POST is made before the session exists,
# so it carries operator = 0; login statistics leave these addresses out.
_OPERATOR_IPS = (
    "(SELECT CASE WHEN src_ip LIKE '::ffff:%.%' THEN substr(src_ip, 8) ELSE src_ip END "
    "FROM requests WHERE operator = 1 "
    "UNION SELECT CASE WHEN src_ip LIKE '::ffff:%.%' THEN substr(src_ip, 8) ELSE src_ip END "
    "FROM sessions)")
_LOGIN_STAT = "(" + _LOGIN + " AND " + _IP + " NOT IN " + _OPERATOR_IPS + ")"
_CANARY = "(r.canary IS NOT NULL AND r.canary != '')"
_BANDS_SQL = {
    "high": "i.score >= 75",
    "medium": "i.score >= 25 AND i.score < 75",
    "low": "i.score >= 0 AND i.score < 25",
    "unknown": "i.score IS NULL",
}
_ROW_COLUMNS = (
    "r.id, r.ts, r.listener, r.src_ip, r.method, r.path, r.query, r.route, r.host, r.status, "
    "r.user_agent, r.ua_class, r.ua_family, r.ja3_hash, r.ja4, r.auth, r.attempted_user, "
    "r.canary, r.tls_version, g.country_code, g.country_name, g.city, g.asn, g.as_org, "
    "i.score")


# -- input validation ---------------------------------------------------------
def band(score: Any) -> str:
    """Score band: high 75 to 100, medium 25 to 74, low 0 to 24, else unknown."""
    if isinstance(score, bool) or not isinstance(score, (int, float)):
        return "unknown"
    if score >= 75:
        return "high"
    if score >= 25:
        return "medium"
    if score >= 0:
        return "low"
    return "unknown"


def normalize_ip(value: Any) -> str:
    """Canonical text of an IP address; IPv4-mapped IPv6 becomes IPv4.

    Raises ValueError for anything that is not a plain address (zone ids,
    prefixes, surrounding spaces, overlong text)."""
    if not isinstance(value, str) or not value or len(value) > 45 or "%" in value \
            or value.strip() != value:
        raise ValueError("bad ip")
    addr = ipaddress.ip_address(value)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return str(addr.ipv4_mapped)
    return str(addr)


def _ip_spellings(ip: str) -> tuple[str, ...]:
    """Every text form under which the source address may have been stored."""
    addr = ipaddress.ip_address(ip)
    if isinstance(addr, ipaddress.IPv4Address):
        n = int(addr)
        return (ip, "::ffff:" + ip, f"::ffff:{n >> 16:x}:{n & 0xFFFF:x}")
    return (ip, addr.exploded)


def validate_range(value: str | None, now: float | None = None) -> tuple[float, float]:
    """(since, until) for a range name; None means the default range."""
    if value is None:
        value = DEFAULT_RANGE
    if not isinstance(value, str) or value not in RANGES:
        raise ValueError("bad range")
    until = time.time() if now is None else float(now)
    return until - RANGES[value], until


def range_name(value: str | None) -> str:
    """The canonical range name (never the caller's text)."""
    if value is None:
        return DEFAULT_RANGE
    for name in RANGES:
        if value == name:
            return name
    raise ValueError("bad range")


def validate_filters(params: Mapping[str, str]) -> dict[str, str]:
    """Feed filters, each checked against its rule; anything else is rejected."""
    out: dict[str, str] = {}
    for key, value in params.items():
        if key not in FILTER_KEYS or not isinstance(value, str):
            raise ValueError("bad filter")
        if key == "class" and value not in UA_CLASSES:
            raise ValueError("bad class")
        if key == "status" and not _STATUS_RE.match(value):
            raise ValueError("bad status")
        if key == "method" and not _METHOD_RE.match(value):
            raise ValueError("bad method")
        if key == "band" and value not in BANDS:
            raise ValueError("bad band")
        if key == "country" and not _COUNTRY_RE.match(value):
            raise ValueError("bad country")
        out[key] = value
    return out


# -- helpers ------------------------------------------------------------------
def _int(v: Any) -> int:
    return int(v) if v is not None else 0


def _text(v: Any, limit: int = MAX_TEXT) -> Any:
    if isinstance(v, str) and len(v) > limit:
        return v[:limit]
    return v


def _display_ip(raw: Any) -> str:
    try:
        return normalize_ip(raw)
    except ValueError:
        return str(raw or "")


def _shape(row: dict[str, Any]) -> dict[str, Any]:
    out = {k: _text(v) for k, v in row.items()}
    out["ip"] = _display_ip(row.get("src_ip"))
    out["band"] = band(row.get("score"))
    return out


def _check_window(since: float, until: float) -> tuple[float, float]:
    since, until = float(since), float(until)
    if math.isnan(since) or math.isnan(until) or until <= since:
        raise ValueError("bad window")
    return since, until


def _series(store: Any, sql_select: str, from_where: str, args: tuple[Any, ...],
            since: float, width: float) -> dict[int, dict[str, Any]]:
    rows = store.query(
        "SELECT CAST((r.ts - ?) / ? AS INTEGER) AS b, " + sql_select + " " + from_where
        + " GROUP BY b", (since, width, *args))
    out: dict[int, dict[str, Any]] = {}
    for row in rows:
        b = min(max(_int(row.get("b")), 0), BUCKETS - 1)
        slot = out.setdefault(b, {})
        for k, v in row.items():
            if k != "b":
                slot[k] = slot.get(k, 0) + _int(v)
    return out


# -- summary ------------------------------------------------------------------
def summary(store: Any, since: float, until: float) -> dict[str, Any]:
    """Overview figures for [since, until): totals, 12 bucket series per
    metric, top countries and client mix."""
    since, until = _check_window(since, until)
    width = (until - since) / BUCKETS
    where = "WHERE r.ts >= ? AND r.ts < ? AND r.operator = 0"
    args: tuple[Any, ...] = (since, until)

    base_sel = ("COUNT(*) AS requests, COUNT(DISTINCT " + _IP + ") AS unique_ips, "
                "SUM(CASE WHEN " + _CANARY + " THEN 1 ELSE 0 END) AS canary_replays, "
                "SUM(CASE WHEN " + _LOGIN_STAT + " THEN 1 ELSE 0 END) AS login_attempts, "
                "SUM(CASE WHEN " + _LOGIN_STAT + " AND r.status = 429 THEN 1 ELSE 0 END) "
                "AS logins_locked")
    base_from = "FROM requests r " + where
    geo_sel = "COUNT(DISTINCT g.country_code) AS countries"
    geo_from = ("FROM requests r " + _GEO + " " + where
                + " AND g.country_code IS NOT NULL AND g.country_code != ''")
    intel_sel = "COUNT(DISTINCT i.ip) AS flagged"
    intel_from = "FROM requests r " + _INTEL + " " + where + " AND i.score >= 75"

    totals = store.query("SELECT " + base_sel + " " + base_from, args)[0]
    countries = store.query("SELECT " + geo_sel + " " + geo_from, args)[0]
    flagged = store.query("SELECT " + intel_sel + " " + intel_from, args)[0]
    unknown = store.query(
        "SELECT COUNT(*) AS n FROM requests r " + _GEO + " " + where  # nosec B608 - fixed names, values are bound
        + " AND (g.lat IS NULL OR g.lon IS NULL)", args)[0]

    buckets: dict[int, dict[str, Any]] = {}
    for sel, frm in ((base_sel, base_from), (geo_sel, geo_from), (intel_sel, intel_from)):
        for b, vals in _series(store, sel, frm, args, since, width).items():
            buckets.setdefault(b, {}).update(vals)
    metrics = ("requests", "unique_ips", "countries", "flagged", "canary_replays",
               "login_attempts", "logins_locked")
    series = {m: [_int(buckets.get(b, {}).get(m)) for b in range(BUCKETS)] for m in metrics}

    top = store.query(
        "SELECT g.country_code AS code, MAX(g.country_name) AS name, COUNT(*) AS n "  # nosec B608 - fixed names, values are bound
        "FROM requests r " + _GEO + " " + where
        + " AND g.country_code IS NOT NULL AND g.country_code != '' "
        "GROUP BY g.country_code ORDER BY n DESC, code LIMIT ?", (*args, TOP_N))
    mix = store.query(
        "SELECT COALESCE(NULLIF(r.ua_class, ''), 'unknown') AS c, COUNT(*) AS n "  # nosec B608 - fixed names, values are bound
        "FROM requests r " + where + " GROUP BY c ORDER BY n DESC, c", args)

    return {
        "since": since,
        "until": until,
        "bucket_seconds": width,
        "requests": _int(totals.get("requests")),
        "unique_ips": _int(totals.get("unique_ips")),
        "countries": _int(countries.get("countries")),
        "flagged": _int(flagged.get("flagged")),
        "canary_replays": _int(totals.get("canary_replays")),
        "login_attempts": _int(totals.get("login_attempts")),
        "logins_locked": _int(totals.get("logins_locked")),
        "location_unknown": _int(unknown.get("n")),
        "series": series,
        "top_countries": [(r["code"], r["name"] or r["code"], _int(r["n"])) for r in top],
        "client_mix": [(r["c"], _int(r["n"])) for r in mix],
    }


# -- request feed -------------------------------------------------------------
def requests(store: Any, after_id: int, limit: int, filters: Mapping[str, str],
             before_id: int = 0) -> list[dict[str, Any]]:
    """Requests with id > after_id (and < before_id when given), newest first,
    at most 200, matching the validated filters."""
    filters = validate_filters(filters)
    after_id, before_id, limit = int(after_id), int(before_id), int(limit)
    if after_id < 0 or before_id < 0:
        raise ValueError("bad id")
    limit = max(1, min(limit, MAX_ROWS))
    clauses = ["r.operator = 0", "r.id > ?"]
    args: list[Any] = [after_id]
    if before_id:
        clauses.append("r.id < ?")
        args.append(before_id)
    if "class" in filters:
        clauses.append("r.ua_class = ?")
        args.append(filters["class"])
    if "status" in filters:
        clauses.append("r.status = ?")
        args.append(int(filters["status"]))
    if "method" in filters:
        clauses.append("r.method = ?")
        args.append(filters["method"])
    if "country" in filters:
        clauses.append("g.country_code = ?")
        args.append(filters["country"])
    if "band" in filters:
        clauses.append(_BANDS_SQL[filters["band"]])
    args.append(limit)
    rows = store.query(
        "SELECT " + _ROW_COLUMNS + " FROM requests r " + _GEO + " " + _INTEL  # nosec B608 - fixed names, values are bound
        + " WHERE " + " AND ".join(clauses) + " ORDER BY r.id DESC LIMIT ?", tuple(args))
    return [_shape(dict(r)) for r in rows]


# -- map ----------------------------------------------------------------------
def map_points(store: Any, since: float) -> list[dict[str, Any]]:
    """Location buckets (1 degree) since ``since``, busiest first. Each point:
    lat, lon, count, worst_score (None when no AbuseIPDB result), band,
    country (code of its busiest country) and label (place name)."""
    rows = store.query(
        "SELECT CAST(ROUND(g.lat) AS INTEGER) AS blat, CAST(ROUND(g.lon) AS INTEGER) AS blon, "  # nosec B608 - fixed names, values are bound
        "g.country_code AS cc, g.country_name AS cn, g.city AS city, COUNT(*) AS n, "
        "MAX(i.score) AS worst FROM requests r " + _GEO + " " + _INTEL
        + " WHERE r.ts >= ? AND r.operator = 0 AND g.lat IS NOT NULL AND g.lon IS NOT NULL "
        "GROUP BY blat, blon, cc, cn, city", (float(since),))
    buckets: dict[tuple[int, int], dict[str, Any]] = {}
    for r in rows:
        key = (_int(r["blat"]), _int(r["blon"]))
        n = _int(r["n"])
        p = buckets.setdefault(key, {"lat": key[0], "lon": key[1], "count": 0,
                                     "worst_score": None, "_best": -1})
        p["count"] += n
        w = r["worst"]
        if w is not None and (p["worst_score"] is None or w > p["worst_score"]):
            p["worst_score"] = int(w)
        if n > p["_best"]:
            p["_best"] = n
            cc = r["cc"] or ""
            p["country"] = cc if _COUNTRY_RE.match(cc) else ""
            name = r["cn"] or cc
            p["label"] = ", ".join(x for x in (r["city"], name) if x) or "Unknown place"
    out = []
    for p in buckets.values():
        p.pop("_best", None)
        p["band"] = band(p["worst_score"])
        out.append(p)
    out.sort(key=lambda p: (-p["count"], p["lat"], p["lon"]))
    return out


def location_unknown(store: Any, since: float) -> int:
    """Requests since ``since`` whose source has no stored location."""
    return _int(store.query(
        "SELECT COUNT(*) AS n FROM requests r " + _GEO  # nosec B608 - fixed names, values are bound
        + " WHERE r.ts >= ? AND r.operator = 0 AND (g.lat IS NULL OR g.lon IS NULL)",
        (float(since),))[0]["n"])


# -- IP profile ---------------------------------------------------------------
def _top(store: Any, col: str, where: str, args: Sequence[Any]) -> list[tuple[str, int]]:
    # col is one of the constant column names below, never input
    rows = store.query(
        "SELECT " + col + " AS k, COUNT(*) AS n FROM requests r " + where + " AND " + col  # nosec B608 - fixed names, values are bound
        + " IS NOT NULL AND " + col + " != '' GROUP BY k ORDER BY n DESC, k LIMIT ?",
        (*tuple(args), TOP_N))
    return [(_text(r["k"]), _int(r["n"])) for r in rows]


def ip_profile(store: Any, ip: str) -> dict[str, Any]:
    """Everything known about one source address (operator rows excluded).
    Raises ValueError when ``ip`` is not an address."""
    ip = normalize_ip(ip)
    spellings = _ip_spellings(ip)
    marks = ",".join("?" * len(spellings))
    where = "WHERE r.operator = 0 AND r.src_ip IN (" + marks + ")"
    args = tuple(spellings)

    geo_rows = store.query(
        "SELECT country_code, country_name, city, lat, lon, asn, as_org, looked_up "
        "FROM ip_geo WHERE ip = ?", (ip,))
    intel_rows = store.query(
        "SELECT score, total_reports, distinct_users, last_reported, isp, usage_type, domain, "
        "country_code, is_tor, is_whitelisted, checked_at FROM ip_intel WHERE ip = ?", (ip,))
    totals = store.query(
        "SELECT COUNT(*) AS n, MIN(r.ts) AS first_seen, MAX(r.ts) AS last_seen, "  # nosec B608 - fixed names, values are bound
        "SUM(CASE WHEN " + _CANARY + " THEN 1 ELSE 0 END) AS canary_replays, "
        "SUM(CASE WHEN " + _LOGIN + " THEN 1 ELSE 0 END) AS login_attempts "
        "FROM requests r " + where, args)[0]
    count = _int(totals.get("n"))
    first, last = totals.get("first_seen"), totals.get("last_seen")

    series = [0] * BUCKETS
    if count and first is not None and last is not None:
        width = max((float(last) - float(first)) / BUCKETS, 1.0)
        for b, vals in _series(store, "COUNT(*) AS n", "FROM requests r " + where, args,
                               float(first), width).items():
            series[b] += _int(vals.get("n"))

    recent = store.query(
        "SELECT " + _ROW_COLUMNS + " FROM requests r " + _GEO + " " + _INTEL + " " + where  # nosec B608 - fixed names, values are bound
        + " ORDER BY r.id DESC LIMIT ?", (*args, MAX_ROWS))
    intel = dict(intel_rows[0]) if intel_rows else None
    addr = ipaddress.ip_address(ip)
    return {
        "ip": ip,
        "version": addr.version,
        "is_global": bool(addr.is_global),
        "geo": dict(geo_rows[0]) if geo_rows else None,
        "intel": intel,
        "band": band(intel.get("score") if intel else None),
        "requests": count,
        "first_seen": first,
        "last_seen": last,
        "canary_replays": _int(totals.get("canary_replays")),
        "login_attempts": _int(totals.get("login_attempts")),
        "series": series,
        "top_paths": _top(store, "r.path", where, args),
        "user_agents": _top(store, "r.user_agent", where, args),
        "ja3": _top(store, "r.ja3_hash", where, args),
        "ja4": _top(store, "r.ja4", where, args),
        "usernames": _top(store, "r.attempted_user", where, args),
        "recent": [_shape(dict(r)) for r in recent],
    }
