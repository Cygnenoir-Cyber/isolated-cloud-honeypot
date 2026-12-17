"""Console routing: path to route template, and dispatch to a Response.

The route table is fixed (the handler, the cygne.access/1 records and the
tests depend on the templates). Task 3 replaces dispatch with the real pages,
API and assets; until then /console serves the earlier console page.

Rules dispatch must keep:
* HTTPS only; plain HTTP gets 404.
* Check the session (handler._session()) before anything else, including the
  method: without a session pages redirect to /login (303) and API and asset
  routes return 404, with the default security headers.
* Responses for a valid session carry csp=handler.CONSOLE_CSP; API responses
  are JSON with Cache-Control no-store (already a default header).
* POST forms check the session-bound CSRF token (handler._console_csrf).
* A method outside the route's methods gets 405 (session holders only).
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Pattern, Tuple

# exact path -> (template, methods)
EXACT: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "/console": ("/console", ("GET",)),
    "/console/feed": ("/console/feed", ("GET",)),
    "/console/map": ("/console/map", ("GET",)),
    "/console/ips": ("/console/ips", ("GET",)),
    "/console/canaries": ("/console/canaries", ("GET",)),
    "/console/logins": ("/console/logins", ("GET",)),
    "/console/settings": ("/console/settings", ("GET",)),
    "/console/integrations": ("/console/integrations", ("GET", "POST")),
    "/console/integrations/remove": ("/console/integrations/remove", ("POST",)),
    "/console/api/summary": ("/console/api/summary", ("GET",)),
    "/console/api/requests": ("/console/api/requests", ("GET",)),
    "/console/api/map": ("/console/api/map", ("GET",)),
    "/console/api/intel/status": ("/console/api/intel/status", ("GET",)),
}
# (pattern, template, methods); group 1 is the parameter (not yet validated)
PATTERNS: List[Tuple[Pattern[str], str, Tuple[str, ...]]] = [
    (re.compile(r"^/console/ip/([^/]{1,64})$"), "/console/ip/{ip}", ("GET",)),
    (re.compile(r"^/console/api/ip/([^/]{1,64})$"), "/console/api/ip/{ip}", ("GET",)),
    (re.compile(r"^/console/assets/([^/]{1,64})$"), "/console/assets/{file}", ("GET",)),
]
UNMATCHED = ("/console/{unmatched}", ("GET",))


def route_for(path: str) -> Tuple[str, Tuple[str, ...]]:
    """(route template, allowed methods) of a path equal to /console or
    starting with /console/. GET implies HEAD."""
    if path in EXACT:
        return EXACT[path]
    for pattern, template, methods in PATTERNS:
        if pattern.match(path):
            return template, methods
    return UNMATCHED


def route_param(path: str, route: str) -> str:
    """The raw parameter of a templated route ('' when there is none)."""
    for pattern, template, _ in PATTERNS:
        if template == route:
            m = pattern.match(path)
            return m.group(1) if m else ""
    return ""


def dispatch(handler: Any, route: str, method: str) -> Any:
    """Return the handler.Response for one console request. method is GET for
    HEAD. Stub: /console GET serves the earlier console page, anything else 404."""
    from ..handler import Response, TEXT
    if route == "/console" and method == "GET":
        return handler._console()
    return Response(404, b"Not found\n", TEXT)
