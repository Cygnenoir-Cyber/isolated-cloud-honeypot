"""Decoy documents: fake config files, API description and crawler files.

Nothing here ever includes a value taken from an anonymous request, and
every text comes from the install's persona, so no two installs match. The
public site pages live in site_pages; the operator console in console/.
"""

from __future__ import annotations

import json
from typing import Any

from .persona import Persona


def dotenv(p: Persona) -> bytes:
    s = p.secrets
    pre = p.pick("envpre", ["", "", p.slug.upper()[:8] + "_"])
    eng = p.pick("dbeng", [("postgres", 5432), ("mysql", 3306), ("mariadb", 3306)])
    rows = [
        (p.pick("e1", ["APP_KEY", "APP_SECRET", "SECRET_KEY", "ENCRYPTION_KEY"]), s["APPKEY"]),
        (p.pick("e2", ["DB_PASSWORD", "DB_PASS", "DATABASE_PASSWORD", "SQL_PASSWORD"]), s["DBPASS"]),
        (p.pick("e3", ["API_TOKEN", "SERVICE_TOKEN", "INTERNAL_TOKEN", "ADMIN_API_TOKEN"]), s["APITOKEN"]),
        (p.pick("e4", ["JWT_SECRET", "SESSION_SECRET", "AUTH_SECRET", "SIGNING_SECRET"]), s["JWT"]),
        (p.pick("e5", ["DB_HOST", "DATABASE_HOST", "SQL_HOST"]), p.host("db")),
        (p.pick("e6", ["DB_USER", "DB_USERNAME", "DATABASE_USER"]), p.pick("dbu", [p.slug[:12], "app", "svc_" + p.word("dbu")])),
        (p.pick("e7", ["DB_NAME", "DB_DATABASE", "DATABASE_NAME"]), p.word("dbname")),
        (p.pick("e8", ["DB_PORT", "DATABASE_PORT"]), str(eng[1])),
        (p.pick("e9", ["APP_ENV", "NODE_ENV", "ENVIRONMENT"]), p.pick("envn", ["production", "prod", "live"])),
        (p.pick("e10", ["LOG_LEVEL", "LOGLEVEL"]), p.pick("ll", ["info", "warn", "error"])),
        (p.pick("e11", ["REDIS_HOST", "CACHE_HOST", "QUEUE_HOST"]), p.host("cache")),
        (p.pick("e12", ["MAIL_FROM", "SMTP_FROM", "SENDER"]), f"{p.word('mail')}@{p.slug}.example"),
    ]
    rows = p.shuffle("envorder", rows[:4] + p.shuffle("envextra", rows[4:])[:p.r("envn2").randint(4, 8)])
    head = p.say("envhead", "{# {settings|environment|config} for " + p.slug + "\n|# {edited|updated} " + str(p.year) + "\n||}")
    q = p.pick("envq", ["", "\"", ""])
    return (head + "".join(f"{pre}{k}={q}{v}{q}\n" for k, v in rows)).encode("ascii")


def git_config(p: Persona) -> bytes:
    host = p.pick("gith", ["git", "code", "scm", "gitlab", "repo"]) + f".{p.slug}.example"
    user = p.pick("gitu", ["deploy", "ci", "build", "bot", "release", "runner"])
    repo = f"{p.word('g1')}/{p.pick('g2', ['web', 'portal', 'api', 'backend', 'site', p.word('g3')])}"
    branch = p.pick("gitb", ["main", "master", "production", "release", "develop"])
    core = p.shuffle("gitc", ["repositoryformatversion = 0", "filemode = true", "bare = false",
                              "logallrefupdates = true"])[:p.r("gitn").randint(3, 4)]
    blocks = [(f"[remote \"origin\"]\n\turl = https://{user}:{p.secrets['GIT']}@{host}/{repo}.git\n"
              "\tfetch = +refs/heads/*:refs/remotes/origin/*\n"),
              f"[branch \"{branch}\"]\n\tremote = origin\n\tmerge = refs/heads/{branch}\n",
              f"[user]\n\tname = {p.name('gitn')}\n\temail = {user}@{p.slug}.example\n"]
    return ("[core]\n" + "".join(f"\t{c}\n" for c in core)
            + "".join(p.shuffle("gitblocks", blocks))).encode("ascii")


def _json(p: Persona, key: str, obj: Any) -> bytes:
    style = p.pick("jsonstyle", [(None, (",", ":")), (2, None), (4, None), (None, None), ("\t", None)])
    return json.dumps(obj, indent=style[0], separators=style[1]).encode("utf-8")


def config_json(p: Persona) -> bytes:
    pairs: list[tuple[str, Any]] = [
        (p.pick("k1", ["service", "app", "name", "product"]), p.word("svc")),
        (p.pick("k2", ["apiKey", "internalApiKey", "serviceKey", "clientSecret", "token"]), p.secrets["CONFIG"]),
        (p.pick("k3", ["region", "zone", "cluster", "site"]), p.word("reg", 1) + str(p.r("rn").randint(1, 9))),
        (p.pick("k4", ["apiBase", "baseUrl", "endpoint"]), f"/api/{p.api}"),
        (p.pick("k5", ["features", "flags", "toggles"]),
         {a.lower(): p.r("f" + a).random() < 0.6 for a in p.areas[:p.r("fn").randint(2, 5)]}),
        (p.pick("k6", ["build", "release", "version"]), p.version),
        (p.pick("k7", ["timeoutMs", "timeout", "pollSeconds"]), p.r("t").choice((5, 15, 30, 2500, 8000, 12000))),
    ]
    return _json(p, "config", dict(p.shuffle("cfgorder", pairs)))


# Shown paths of the API; the handler serves them under any version.
def _operations(p: Persona) -> list[tuple[str, str, str, bool]]:
    v = f"/api/{p.api}"
    t = p.things
    return [
        (f"{v}/status", "get", p.say("o1", "{Health|Service health|Status|Liveness}{| check| probe}"), False),
        (f"{v}/auth/login", "post", p.say("o2", "{Sign in|Log in|Get a token|Start a session|Create a token}"), False),
        (f"{v}/users", "get", p.say("o3", "{List|Browse|Page through|All} {users|accounts|members|people}"), True),
        (f"{v}/users/{{id}}", "get", p.say("o4", "{One|A single|Fetch one|Read one} {user|account|member}"), True),
        (f"{v}/keys", "get", p.say("o5", "{List|Show|Your|All} {keys|API keys|access keys}"), True),
        (f"{v}/admin/export", "post", p.say("o6", "{Export|Dump|Download|Bulk export} {all|every|the} {|account }") + t, True),
        ("/graphql", "post", p.say("o7", "{GraphQL|Graph queries|Query endpoint|Graph API}"), True),
    ]


def openapi(p: Persona) -> bytes:
    ok = p.say("ok", "{OK|Success|Done|Fine|The result|Result}")
    no = p.say("no", "{Unauthorized|Not signed in|Token missing|No access|Denied}")
    scheme = p.pick("sch", ["bearer", "token", "bearerAuth", p.word("sch"), p.word("sch2")])
    paths: dict[str, Any] = {}
    for path, method, summary, secured in p.shuffle("ops", _operations(p)):
        op: dict[str, Any] = {"summary": summary, "operationId": p.word("op" + path),
                              "tags": [p.pick("tag" + path, p.areas)],
                              "responses": {"200": {"description": ok}, "401": {"description": no}}}
        if secured:
            op["security"] = [{scheme: []}]
        op["x-" + p.word("ext")] = p.r("x" + path).randint(1, 999)
        paths[path] = {method: {k: op[k] for k in p.shuffle("opk" + path, op)}}
    doc = [("openapi", p.pick("oav", ["3.0.0", "3.0.1", "3.0.2", "3.0.3", "3.1.0"])),
           ("info", {"title": p.site + p.pick("oat", [" API", "", " REST API", " public API"]), "version": p.version}),
           ("components", {"securitySchemes": {scheme: {"type": "http", "scheme": "bearer"}}}),
           ("paths", paths)]
    return _json(p, "openapi", dict(doc[:1] + p.shuffle("oao", doc[1:])))


def robots(p: Persona) -> bytes:
    lines = ["/admin", f"/api/{p.api}/admin/", "/.env", "/" + p.word("rb1"), f"/{p.word('rb2')}/", "/search", "/tmp/"]  # nosec B108 - a decoy path in robots.txt
    keep = p.shuffle("robots", lines)[:p.r("rbn").randint(3, 6)]
    if "/admin" not in keep:
        keep.append("/admin")
    delay = p.pick("rbd", ["", "", f"Crawl-delay: {p.r('rbx').randint(2, 20)}\n"])
    return ("User-agent: *\n" + "".join(f"Disallow: {x}\n" for x in keep) + delay
            + p.pick("rbs", ["Sitemap: /sitemap.xml\n", "\nSitemap: /sitemap.xml\n"])).encode("ascii")


def sitemap(p: Persona) -> bytes:
    urls = p.shuffle("sm", ["/", "/docs", "/login", "/pricing", "/status"])[:p.r("smn").randint(3, 5)]
    r = p.r("smd")
    nl = p.pick("smnl", ["", "\n"])
    extra = p.pick("smx", ["", "<priority>0.{}</priority>", "<changefreq>weekly</changefreq>", "<changefreq>monthly</changefreq>"])
    items = "".join(f"<url><loc>{u}</loc><lastmod>{p.year}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}</lastmod>"
                    + extra.format(r.randint(1, 9)) + f"</url>{nl}" for u in urls)
    return ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n"
            f"<urlset xmlns=\"http://www.sitemaps.org/schemas/sitemap/0.9\">{nl}{items}</urlset>\n").encode("ascii")


def security_txt(p: Persona) -> bytes:
    box = p.pick("sec", ["security", "secure", "abuse", "psirt", "infosec", "trust"])
    r = p.r("secd")
    lines = [f"Contact: mailto:{box}@{p.slug}.example",
             f"Expires: {r.randint(2028, 2032)}-{r.randint(1, 12):02d}-{r.randint(1, 28):02d}T{r.randint(0, 23):02d}:00:00Z",
             "Preferred-Languages: " + p.pick("secl", ["en", "en, de", "en, fr", "en, es", "en, sv"])]
    return ("\n".join(p.shuffle("seco", lines)) + "\n").encode("ascii")


def llms_txt(p: Persona) -> bytes:
    v = f"/api/{p.api}"
    links = [
        "- [{Spec|OpenAPI|API spec|Schema}](/openapi.json): {all|the} {routes|endpoints|calls}",
        "- [{Guide|Docs|Reference|Manual}](/docs): {tokens|sign in|auth} and {samples|examples|usage}",
        f"- [{{Export|Bulk export|Data dump}}]({v}/admin/export): {{for|only for}} {{admins|staff|owners}}",
        "- [{Plans|Prices|Pricing}](/pricing): {what it costs|tiers|limits}",
    ]
    body = "\n".join(p.say(f"ll{i}", x) for i, x in enumerate(p.shuffle("llo", links)))
    return (f"# {p.site}\n\n> " + p.say("llq", "{An API|A service|A platform|Software} for ") + p.things
            + p.say("llq2", "{| and " + p.metric + "}.\n\n## {API|Links|Start here|Pages|Developers}\n\n")
            + body + "\n").encode("utf-8")


def fake_users(p: Persona) -> bytes:
    wrap = p.pick("uw", ["users", "data", "items", "results", "accounts"])
    note = p.pick("un", ["cursor", "next", "sync_token", "export_key"])
    return _json(p, "users", {wrap: p.users(), note: p.secrets["USERS"]})


def status_json(p: Persona) -> bytes:
    doc = [(p.pick("sj1", ["status", "state", "health"]), p.pick("sj2", ["ok", "up", "healthy", "pass"])),
           (p.pick("sj3", ["version", "build", "release"]), p.version),
           (p.pick("sj4", ["node", "host", "service", "pod"]), p.word("node") + "-" + str(p.r("nd").randint(1, 90)))]
    return _json(p, "status", dict(p.shuffle("sjo", doc)[:p.r("sjn").randint(2, 3)]))


def error_json(p: Persona, kind: str) -> bytes:
    """kind: credentials, token, missing, scope."""
    code, text = {
        "credentials": ("{bad|wrong|invalid}_{login|credentials}", "{Wrong|Bad|Incorrect} {login|username or password}"),
        "token": ("{bad|invalid|unknown}_token", "{Token|Key} {not valid|rejected|unknown}"),
        "missing": ("{token|auth|login}_{required|missing}", "{Sign in|Token|Authentication} {first|required|needed}"),
        "scope": ("{forbidden|no_scope|not_allowed}", "{Not allowed|Scope missing|Role too low}"),
    }[kind]
    code, text = p.say("ec" + kind, code), p.say("et" + kind, text)
    shape = p.pick("eshape", range(5))
    key = p.pick("ekey", ["error", "code", "reason", "err"])
    doc: Any = [{key: code}, {key: code, "message": text}, {"message": text}, {key: {"id": code, "detail": text}},
                {"ok": False, key: text}][shape]
    return _json(p, "error", doc)


def error_text(p: Persona, status: int, plain: bool = False) -> tuple[bytes, str]:
    """(body, content type) of an error page, in one of the shapes that common
    servers use, so an unknown path looks like any other site's."""
    phrase = {400: "Bad Request", 401: "Unauthorized", 403: "Forbidden", 404: "Not Found", 405: "Method Not Allowed",
              414: "URI Too Long", 500: "Internal Server Error"}.get(status, "Error")
    server = p.server_header.split("/")[0]
    html = "text/html"
    if server in ("nginx", "openresty"):
        ver = p.server_header.split(" ")[0]
        return (f"<html>\r\n<head><title>{status} {phrase}</title></head>\r\n<body>\r\n<center><h1>{status} {phrase}"
                f"</h1></center>\r\n<hr><center>{ver}</center>\r\n</body>\r\n</html>\r\n").encode("ascii"), html
    if server == "Apache":
        return (f"<!DOCTYPE HTML PUBLIC \"-//IETF//DTD HTML 2.0//EN\">\n<html><head>\n<title>{status} {phrase}</title>\n"
                f"</head><body>\n<h1>{phrase}</h1>\n</body></html>\n").encode("ascii"), "text/html; charset=iso-8859-1"
    text = p.pick("errs", [f"{status} {phrase}", phrase.lower(), f"{phrase}\n", f"{status} {phrase.lower()}\n", phrase])
    return text.encode("ascii"), "text/plain; charset=utf-8"
