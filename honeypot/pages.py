"""Decoy documents: fake config files, API description and crawler files.

Nothing here ever includes a value taken from an anonymous request. The
public site pages live in site_pages; the operator console in console/.
"""

from __future__ import annotations

import json
from typing import Any, Dict


# ---------------------------------------------------------------------------
# Decoy documents. Every fake secret is an obvious canary string.
# ---------------------------------------------------------------------------

def canary_value(canary_id: str, label: str) -> str:
    return f"CANARY-{canary_id}-{label.upper()}-NOT-A-SECRET"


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
