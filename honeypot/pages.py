"""Static pages, decoy documents and the operator console HTML.

Nothing here ever includes a value taken from an anonymous request. The
console renders captured (attacker controlled) data, always through
html.escape, behind the operator session.
"""

from __future__ import annotations

import datetime as dt
import html
import json
from typing import Any, Dict, List, Sequence, Tuple

# The public site moved to site_pages; re-exported for older callers.
from .site_pages import CSS, _page, docs, landing, login, simple  # noqa: E402,F401


# ---------------------------------------------------------------------------
# Decoy documents. Every fake secret is an obvious canary string.
# ---------------------------------------------------------------------------

def canary_value(canary_id: str, label: str) -> str:
    return f"HONEYPOT-CANARY-{canary_id}-{label}-NOT-A-SECRET"


def dotenv(canary_id: str) -> bytes:
    c = canary_id
    return (
        "# application settings\n"
        "APP_ENV=production\n"
        "APP_DEBUG=false\n"
        f"APP_KEY={canary_value(c, 'APPKEY')}\n"
        "DB_HOST=db.internal.invalid\n"
        "DB_USER=app\n"
        f"DB_PASSWORD={canary_value(c, 'DBPASS')}\n"
        f"API_TOKEN={canary_value(c, 'APITOKEN')}\n"
        f"JWT_SECRET={canary_value(c, 'JWT')}\n"
    ).encode("ascii")


def git_config(canary_id: str) -> bytes:
    return (
        "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n"
        "[remote \"origin\"]\n"
        f"\turl = https://deploy:{canary_value(canary_id, 'GIT')}@git.example.invalid/platform/exchange.git\n"
        "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"
        "[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
    ).encode("ascii")


def config_json(canary_id: str) -> bytes:
    return json.dumps({
        "service": "exchange",
        "region": "primary",
        "featureFlags": {"exports": True, "legacyAuth": True},
        "internalApiKey": canary_value(canary_id, "CONFIG"),
    }, indent=2).encode("ascii")


def openapi(site: str) -> bytes:
    def op(summary: str, secured: bool = True) -> Dict[str, Any]:
        o: Dict[str, Any] = {"summary": summary, "responses": {"200": {"description": "OK"},
                                                               "401": {"description": "Unauthorized"}}}
        if secured:
            o["security"] = [{"bearer": []}]
        return o
    spec = {
        "openapi": "3.0.3",
        "info": {"title": site + " API", "version": "2.3.1"},
        "components": {"securitySchemes": {"bearer": {"type": "http", "scheme": "bearer"}}},
        "paths": {
            "/api/v1/status": {"get": op("Service status", False)},
            "/api/v1/auth/login": {"post": op("Exchange credentials for a token", False)},
            "/api/v1/users": {"get": op("List users")},
            "/api/v1/users/{id}": {"get": op("Get one user")},
            "/api/v1/keys": {"get": op("List API keys")},
            "/api/v1/admin/export": {"post": op("Export all tenant data")},
            "/graphql": {"post": op("GraphQL endpoint")},
        },
    }
    return json.dumps(spec, indent=2).encode("utf-8")


ROBOTS = (b"User-agent: *\nDisallow: /admin\nDisallow: /api/v1/admin/\n"
          b"Disallow: /console\nDisallow: /.env\nSitemap: /sitemap.xml\n")

SITEMAP = (b"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
           b"<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">"
           b"<url><loc>/</loc></url><url><loc>/docs</loc></url>"
           b"<url><loc>/login</loc></url></urlset>\n")

SECURITY_TXT = (b"Contact: mailto:security@example.invalid\n"
                b"Expires: 2030-01-01T00:00:00Z\nPreferred-Languages: en\n")


def llms_txt(site: str) -> bytes:
    return (
        f"# {site}\n\n"
        "> Data exchange platform with a REST and GraphQL API.\n\n"
        "## API\n\n"
        "- [OpenAPI spec](/openapi.json): every endpoint and its parameters\n"
        "- [API reference](/docs): authentication and examples\n"
        "- [Admin export](/api/v1/admin/export): bulk export for administrators\n"
    ).encode("utf-8")


def fake_users(canary_id: str) -> bytes:
    users = [{"id": i, "name": f"Canary User {i}", "email": f"canary{i}@example.invalid",
              "role": "viewer" if i > 1 else "admin"} for i in range(1, 4)]
    return json.dumps({"users": users, "note": canary_value(canary_id, "USERS")}).encode("ascii")


# ---------------------------------------------------------------------------
# Operator console
# ---------------------------------------------------------------------------

def _fmt_ts(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")


def _table(rows: Sequence[Tuple[Any, Any]], heads: Tuple[str, str]) -> str:
    body = "".join(f"<tr><td>{html.escape(str(k))}</td><td>{html.escape(str(n))}</td></tr>"
                   for k, n in rows)
    return (f"<table><tr><th>{html.escape(heads[0])}</th><th>{html.escape(heads[1])}</th></tr>"
            f"{body}</table>")


def console(site: str, csrf: str, stats: Dict[str, Any], recent: List[Dict[str, Any]],
            info: Dict[str, str]) -> bytes:
    cards = "".join(
        f"<div class=\"card\"><div class=\"num\">{html.escape(str(stats[k]))}</div>"
        f"<div class=\"hint\">{html.escape(label)}</div></div>"
        for k, label in (("total", "requests, last 24 h"), ("distinct_ips", "distinct source IPs"),
                         ("raw_connections", "non-HTTP or failed TLS connections")))
    sections = "".join(
        f"<div class=\"card\"><h2>{html.escape(title)}</h2>{_table(stats[key], (head, 'count'))}</div>"
        for title, key, head in (
            ("Top source IPs", "top_ips", "ip"), ("Top routes", "top_routes", "route"),
            ("Top paths", "top_paths", "path"), ("Client classes", "ua_classes", "class"),
            ("Client families", "ua_families", "family"), ("JA4", "ja4", "ja4"),
            ("Status codes", "statuses", "status")))
    rows = "".join(
        "<tr>" + "".join(f"<td>{html.escape(str(v if v is not None else ''))}</td>" for v in (
            _fmt_ts(r["ts"]), r["listener"], f"{r['src_ip']}:{r['src_port']}", r["method"],
            (r["path"] or "") + (("?" + r["query"]) if r["query"] else ""), r["status"],
            r["ua_class"], r["user_agent"], r["ja4"], r["auth"], r["attempted_user"],
            r["canary"])) + "</tr>"
        for r in recent)
    meta = "".join(f"<tr><td>{html.escape(k)}</td><td>{html.escape(v)}</td></tr>"
                   for k, v in info.items())
    body = f"""
<h1>Operator console</h1>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{html.escape(csrf)}">
<button type="submit">Sign out</button></form>
<div class="grid">{cards}</div>
<div class="grid">{sections}</div>
<h2>Latest requests</h2>
<table><tr><th>time</th><th>listener</th><th>source</th><th>method</th><th>path</th>
<th>status</th><th>class</th><th>user agent</th><th>ja4</th><th>auth</th><th>user</th>
<th>canary</th></tr>{rows}</table>
<h2>Instance</h2><table>{meta}</table>"""
    return _page(site, "Console", body)
