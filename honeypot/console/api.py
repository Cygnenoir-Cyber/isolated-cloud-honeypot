"""Internal JSON API of the operator console (``/console/api/...``).

The router checks the session and the method; this module only validates the
parameters and builds the body. Any rejected input gives 400 with
``{"error": "bad_request"}`` and nothing from the request is echoed back.
"""

from __future__ import annotations

import json
import re
from typing import Any, Dict, Optional, Tuple

from . import queries, regions

_ID_RE = re.compile(r"\A[0-9]{1,18}\Z")
_LIMIT_RE = re.compile(r"\A[0-9]{1,4}\Z")
BAD_REQUEST: Dict[str, Any] = {"error": "bad_request"}
NOT_FOUND: Dict[str, Any] = {"error": "not_found"}


def _only(params: Dict[str, str], allowed: Tuple[str, ...]) -> None:
    for key in params:
        if key not in allowed:
            raise ValueError("unknown parameter")


def _id(value: Optional[str]) -> int:
    if value is None:
        return 0
    if not _ID_RE.match(value):
        raise ValueError("bad id")
    return int(value)


def _limit(value: Optional[str]) -> int:
    if value is None:
        return 50
    if not _LIMIT_RE.match(value) or int(value) < 1:
        raise ValueError("bad limit")
    return min(int(value), queries.MAX_ROWS)


def honeypot_marker(app: Any) -> Optional[Dict[str, Any]]:
    """The honeypot's own region and its map coordinates, when known."""
    region = getattr(getattr(app, "cfg", None), "region", "") or ""
    if region not in regions.COORDS:
        return None
    lat, lon = regions.COORDS[region]
    return {"region": region, "lat": lat, "lon": lon}


def _summary(store: Any, params: Dict[str, str]) -> Dict[str, Any]:
    _only(params, ("range",))
    name = queries.range_name(params.get("range"))
    since, until = queries.validate_range(name)
    body = queries.summary(store, since, until)
    body["range"] = name
    return body


def _requests(store: Any, params: Dict[str, str]) -> Dict[str, Any]:
    _only(params, ("after", "before", "limit") + queries.FILTER_KEYS)
    after = _id(params.get("after"))
    before = _id(params.get("before"))
    limit = _limit(params.get("limit"))
    filters = queries.validate_filters(
        {k: v for k, v in params.items() if k in queries.FILTER_KEYS})
    rows = queries.requests(store, after, limit, filters, before_id=before)
    last_id = max([after] + [int(r["id"]) for r in rows])
    return {"rows": rows, "last_id": last_id}


def _map(store: Any, app: Any, params: Dict[str, str]) -> Dict[str, Any]:
    _only(params, ("range",))
    name = queries.range_name(params.get("range"))
    since, _ = queries.validate_range(name)
    return {
        "range": name,
        "points": queries.map_points(store, since),
        "location_unknown": queries.location_unknown(store, since),
        "honeypot": honeypot_marker(app),
    }


def _ip(store: Any, params: Dict[str, str], ip: Optional[str]) -> Dict[str, Any]:
    _only(params, ())
    if ip is None:
        raise ValueError("missing ip")
    return queries.ip_profile(store, ip)


def _intel_status(store: Any, params: Dict[str, str]) -> Dict[str, Any]:
    _only(params, ())
    from honeypot import intel  # Task 1 module; imported late so a stub suffices
    return dict(intel.status(store))


def handle(store: Any, app: Any, name: str, params: Dict[str, str],
           ip: Optional[str]) -> Tuple[int, Dict[str, Any]]:
    """(status, body) for one API call. ``name`` is summary, requests, map,
    ip or intel_status; ``ip`` is the raw path segment for ``ip``."""
    try:
        if name == "summary":
            return 200, _summary(store, params)
        if name == "requests":
            return 200, _requests(store, params)
        if name == "map":
            return 200, _map(store, app, params)
        if name == "ip":
            return 200, _ip(store, params, ip)
        if name == "intel_status":
            return 200, _intel_status(store, params)
    except ValueError:
        return 400, dict(BAD_REQUEST)
    return 404, dict(NOT_FOUND)


def to_json(body: Any) -> bytes:
    """UTF-8 JSON safe to serve even if sniffed as HTML: ``<``, ``>`` and ``&``
    are written as ``\\u003c`` style escapes, non-ASCII as ``\\u`` escapes, so
    hostile captured strings stay inert data."""
    text = json.dumps(body, ensure_ascii=True, separators=(",", ":"), default=str)
    return (text.replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("&", "\\u0026").encode("ascii"))
