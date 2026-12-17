"""Operator console routing: route table, session gate, input checks, dispatch.

The handler resolves every path equal to /console or under /console/ through
route_for() and hands the request to dispatch(). Without an operator session
pages redirect to /login and the API and assets answer 404, so strangers never
learn that either exists. Every response from here carries CONSOLE_CSP.
"""

from __future__ import annotations

import hmac
import ipaddress
import os
import re
import sys
import time
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qsl, unquote

GET = ("GET",)
GET_POST = ("GET", "POST")
POST = ("POST",)

EXACT: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "/console": ("/console", GET),
    "/console/feed": ("/console/feed", GET),
    "/console/map": ("/console/map", GET),
    "/console/ips": ("/console/ips", GET),
    "/console/canaries": ("/console/canaries", GET),
    "/console/logins": ("/console/logins", GET),
    "/console/settings": ("/console/settings", GET),
    "/console/integrations": ("/console/integrations", GET_POST),
    "/console/integrations/remove": ("/console/integrations/remove", POST),
    "/console/api/summary": ("/console/api/summary", GET),
    "/console/api/requests": ("/console/api/requests", GET),
    "/console/api/map": ("/console/api/map", GET),
    "/console/api/intel/status": ("/console/api/intel/status", GET),
}
PREFIXES: List[Tuple[str, str, Tuple[str, ...]]] = [
    ("/console/api/ip/", "/console/api/ip/{ip}", GET),
    ("/console/ip/", "/console/ip/{ip}", GET),
    ("/console/assets/", "/console/assets/{file}", GET),
]
UNMATCHED = ("/console/{unmatched}", ("GET",))
METHODS: Dict[str, Tuple[str, ...]] = dict(
    [(t, m) for t, m in EXACT.values()] + [(t, m) for _, t, m in PREFIXES])

PAGES = {"/console", "/console/feed", "/console/map", "/console/ips", "/console/canaries",
         "/console/logins", "/console/settings", "/console/integrations",
         "/console/integrations/remove", "/console/ip/{ip}"}

RANGES: Dict[str, float] = {"1h": 3600.0, "24h": 86400.0, "7d": 7 * 86400.0, "30d": 30 * 86400.0}
DEFAULT_RANGE = "24h"
UA_CLASSES = ("ai_crawler", "ai_agent", "scanner", "crawler", "script", "browser", "none",
              "unknown")
BANDS = ("high", "medium", "low", "unknown")
FILTER_RULES: Dict[str, Any] = {
    "class": lambda v: v in UA_CLASSES,
    "status": re.compile(r"^[0-9]{3}$").match,
    "method": re.compile(r"^[A-Z]{3,7}$").match,
    "band": lambda v: v in BANDS,
    "country": re.compile(r"^[A-Z]{2}$").match,
}
FILTERS = tuple(FILTER_RULES)
SEARCH_RE = re.compile(r"^[0-9A-Fa-f.:]{1,45}$")
INT_RE = re.compile(r"^[0-9]{1,18}$")
SEGMENT_RE = re.compile(r"^[0-9A-Fa-f.:%]{2,64}$")

# Which query parameters each page accepts. Anything else is a 400. The API
# routes are checked by api.handle (Task 3a), which applies the same rules.
ALLOWED: Dict[str, Tuple[str, ...]] = {
    "/console": ("range",),
    "/console/feed": FILTERS + ("before",),
    "/console/map": ("range",),
    "/console/ips": ("range", "q"),
    "/console/canaries": ("range",),
    "/console/logins": ("range",),
    "/console/settings": (),
    "/console/integrations": ("done",),
    "/console/integrations/remove": (),
    "/console/ip/{ip}": (),
    "/console/assets/{file}": (),
}
API_NAMES: Dict[str, str] = {
    "/console/api/summary": "summary", "/console/api/requests": "requests",
    "/console/api/map": "map", "/console/api/intel/status": "intel_status",
    "/console/api/ip/{ip}": "ip",
}
DONE_NOTICES = ("saved", "removed")

FORM_MAX = 512

ASSET_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets")
ASSETS: Dict[str, str] = {
    "console.css": "text/css; charset=utf-8",
    "console.js": "text/javascript; charset=utf-8",
    "honeypot.svg": "image/svg+xml",
    "cygne.png": "image/png",
}
_asset_cache: Dict[str, bytes] = {}


class BadRequest(ValueError):
    """Input that fails the console's strict checks; answered with 400."""


class Params:
    """Validated query parameters for one console request."""

    def __init__(self, range_key: str = DEFAULT_RANGE, filters: Optional[Dict[str, str]] = None,
                 before: int = 0, q: str = "", done: str = "") -> None:
        self.range_key = range_key
        self.filters = filters or {}
        self.before = before
        self.q = q
        self.done = done

    @property
    def range_s(self) -> float:
        return RANGES[self.range_key]


def route_for(path: str) -> Tuple[str, Tuple[str, ...]]:
    """Template and allowed methods for a path equal to /console or under it."""
    if path in EXACT:
        return EXACT[path]
    for prefix, template, methods in PREFIXES:
        if path.startswith(prefix) and len(path) > len(prefix) and "/" not in path[len(prefix):]:
            return template, methods
    return UNMATCHED


def query_dict(query: str) -> Dict[str, str]:
    """name -> value; undecodable, overlong or repeated parameters are a 400."""
    if len(query) > 2048:
        raise BadRequest("query too long")
    try:
        pairs = parse_qsl(query, keep_blank_values=True, strict_parsing=False, max_num_fields=16,
                          errors="strict")
    except (ValueError, UnicodeDecodeError):
        raise BadRequest("unparsable query")
    seen: Dict[str, str] = {}
    for name, value in pairs:
        if name in seen:
            raise BadRequest("repeated parameter")
        seen[name] = value
    return seen


def parse_params(route: str, query: str) -> Params:
    """Strict parsing for pages: known names only, each once, each value checked."""
    allowed = ALLOWED.get(route, ())
    seen = query_dict(query)
    if any(name not in allowed for name in seen):
        raise BadRequest("unknown parameter")
    p = Params()
    if "range" in seen:
        if seen["range"] not in RANGES:
            raise BadRequest("range")
        p.range_key = seen["range"]
    for name in FILTERS:
        value = seen.get(name, "")
        if value == "":  # an empty form field means "any"
            continue
        if name == "country":  # typed into the filter form; links already send upper case
            value = value.upper()
        if not FILTER_RULES[name](value):
            raise BadRequest(name)
        p.filters[name] = value
    if seen.get("before"):
        if not INT_RE.match(seen["before"]):
            raise BadRequest("before")
        p.before = int(seen["before"])
    if seen.get("q"):
        q = seen["q"].strip()
        if q and not SEARCH_RE.match(q):
            raise BadRequest("q")
        p.q = q
    if seen.get("done"):
        if seen["done"] not in DONE_NOTICES:
            raise BadRequest("done")
        p.done = seen["done"]
    return p


def parse_ip(segment: str) -> str:
    """The IP from a path segment, IPv4-mapped IPv6 reduced to IPv4."""
    if not SEGMENT_RE.match(segment):
        raise BadRequest("ip")
    text = unquote(segment)
    try:
        addr = ipaddress.ip_address(text)
    except ValueError:
        raise BadRequest("ip")
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return str(addr)


def read_asset(name: str) -> Optional[bytes]:
    if name not in ASSETS:
        return None
    if name not in _asset_cache:
        with open(os.path.join(ASSET_DIR, name), "rb") as fh:
            _asset_cache[name] = fh.read()
    return _asset_cache[name]


def _form(handler: Any, names: Tuple[str, ...]) -> Optional[Dict[str, str]]:
    """A small urlencoded form with exactly the given field names, or None."""
    ctype = (handler.headers.get("Content-Type") or "").split(";")[0].strip().lower()
    body = handler.body or b""
    if ctype != "application/x-www-form-urlencoded" or len(body) > FORM_MAX:
        return None
    try:
        pairs = parse_qsl(body.decode("ascii"), keep_blank_values=True, strict_parsing=True,
                          max_num_fields=len(names))
    except (ValueError, UnicodeDecodeError):
        return None
    fields = dict(pairs)
    if len(fields) != len(pairs) or set(fields) != set(names):
        return None
    return fields


def dispatch(handler: Any, route: str, method: str) -> Any:
    """Serve one console request. Always returns a handler.Response."""
    from ..handler import CONSOLE_CSP, HTML, JSON, TEXT, Response

    def plain(status: int, text: str, headers: Optional[List[Tuple[str, str]]] = None) -> Any:
        return Response(status, (text + "\n").encode("ascii"), TEXT, headers, csp=CONSOLE_CSP)

    def page(body: bytes, status: int = 200) -> Any:
        return Response(status, body, HTML, csp=CONSOLE_CSP)

    def redirect(location: str) -> Any:
        return Response(303, b"", TEXT, [("Location", location)], csp=CONSOLE_CSP)

    def api_body(status: int, body: Any) -> Any:
        from . import api
        return Response(status, api.to_json(body), JSON, csp=CONSOLE_CSP)

    not_found = plain(404, "Not found")
    if not handler.is_tls:
        return Response(404, b"Not found\n", TEXT)
    th = handler._session()
    if not th:
        # Strangers get the same answer and headers as anywhere else on the
        # site, so nothing hints that a console exists.
        # The same for every /console path, whatever the method, so no route
        # name can be confirmed.
        return Response(303, b"", TEXT, [("Location", "/login")])
    if route not in METHODS or method not in METHODS[route]:  # /console/{unmatched}
        return not_found

    app = handler.server.app
    path = handler.ctx.get("path") or ""
    segment = path.rsplit("/", 1)[-1]
    query = handler.ctx.get("query") or ""

    if route == "/console/assets/{file}":
        body = read_asset(segment) if not query else None
        if body is None:
            return not_found
        return Response(200, body, ASSETS[segment], csp=CONSOLE_CSP)

    if route in API_NAMES:
        from . import api
        try:
            params = query_dict(query)
        except BadRequest:
            return api_body(400, {"error": "bad_request"})
        try:
            status, body = api.handle(app.store, app, API_NAMES[route], params,
                                      unquote(segment) if route == "/console/api/ip/{ip}" else None)
        except Exception as exc:  # noqa: BLE001 - never a traceback, never the input
            print(f"console api {API_NAMES[route]}: {type(exc).__name__}", file=sys.stderr)
            return api_body(500, {"error": "internal"})
        return api_body(status, body)

    try:
        params = parse_params(route, query)
        ip = parse_ip(segment) if route == "/console/ip/{ip}" else ""
    except BadRequest:
        return plain(400, "Bad request")

    from . import pages
    csrf = handler._console_csrf(th)
    now = time.time()
    ctx = pages.PageCtx(app, csrf, params, now)
    try:
        return _page_response(handler, app, ctx, route, method, ip, csrf, now, page, plain, redirect)
    except Exception as exc:  # noqa: BLE001 - an error page, never a traceback
        print(f"console page {route}: {type(exc).__name__}", file=sys.stderr)
        return page(pages.error_page(ctx), 500)


def _page_response(handler: Any, app: Any, ctx: Any, route: str, method: str, ip: str,
                   csrf: str, now: float, page: Any, plain: Any, redirect: Any) -> Any:
    from . import pages
    params = ctx.params
    if route == "/console":
        return page(pages.overview(ctx))
    if route == "/console/feed":
        return page(pages.feed(ctx))
    if route == "/console/map":
        return page(pages.map_page(ctx))
    if route == "/console/ips":
        if params.q:
            try:
                return redirect("/console/ip/" + parse_ip(params.q))
            except BadRequest:
                pass
        return page(pages.ips(ctx))
    if route == "/console/ip/{ip}":
        return page(pages.ip_profile(ctx, ip))
    if route == "/console/canaries":
        return page(pages.canaries(ctx))
    if route == "/console/logins":
        return page(pages.logins(ctx))
    if route == "/console/settings":
        return page(pages.settings(ctx))
    if route in ("/console/integrations", "/console/integrations/remove"):
        if method == "GET":
            return page(pages.integrations(ctx))
        return _integrations_post(handler, app, ctx, route, csrf, now, page, plain, redirect)
    return plain(404, "Not found")


def _integrations_post(handler: Any, app: Any, ctx: Any, route: str, csrf: str, now: float,
                       page: Any, plain: Any, redirect: Any) -> Any:
    """Save or remove the AbuseIPDB key. The key is never echoed or logged."""
    from . import pages
    from .. import intel
    if len(handler.body or b"") > FORM_MAX:
        return plain(400, "Bad request")
    saving = route == "/console/integrations"
    fields = _form(handler, ("csrf", "key") if saving else ("csrf",))
    if fields is None:
        token = _form(handler, ("csrf",)) if saving else None
        if token is None or not hmac.compare_digest(token.get("csrf", ""), csrf):
            return plain(403, "Forbidden")
        return page(pages.integrations(ctx, error="Paste the key before saving."), 400)
    if not hmac.compare_digest(fields.get("csrf", ""), csrf):
        return plain(403, "Forbidden")
    bucket = getattr(app, "bucket", None)
    if saving:
        key_text = fields.get("key", "")
        fields["key"] = ""
        try:
            intel.save_key(bucket, key_text, now)
        except ValueError:
            return page(pages.integrations(
                ctx, error="That does not look like an AbuseIPDB key. Nothing was saved."), 400)
        except Exception as exc:  # noqa: BLE001 - the message could quote the key; log the type only
            print(f"integrations: save failed ({type(exc).__name__})", file=sys.stderr)
            return page(pages.integrations(
                ctx, error="The key could not be stored in the bucket. Nothing was saved."), 502)
        app.intel_fast_until = now + 180
        return redirect("/console/integrations?done=saved")
    try:
        intel.remove_key(bucket)
    except Exception as exc:  # noqa: BLE001
        print(f"integrations: remove failed ({type(exc).__name__})", file=sys.stderr)
        return page(pages.integrations(ctx, error="The key could not be removed. Try again."), 502)
    return redirect("/console/integrations?done=removed")
