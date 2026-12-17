"""The request handler: routing, decoys, operator login, and recording."""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.server
import json
import re
import socket
import sys
import time
from typing import Any, Dict, List, Optional, Tuple

from . import cygne_access, fingerprint, pages, site_pages
from .auth import (LOGIN_BODY_MAX, PRE_COOKIE, SESSION_ABSOLUTE_S, SESSION_COOKIE,
                   COOKIE_VALUE_RE, new_token, parse_login_body, safe_username)

MAX_REQUEST_LINE = 8192
MAX_BODY_READ = 64 * 1024
MAX_DECLARED_BODY = 10 * 1024 * 1024
BODY_SAMPLE = 2048
HEADER_VALUE_MAX = 1024
HEADERS_TOTAL_MAX = 16 * 1024

SECURITY_HEADERS: List[Tuple[str, str]] = [
    ("Content-Security-Policy", "default-src 'none'; style-src 'self'; img-src 'self'; "
                                "form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
    ("X-Content-Type-Options", "nosniff"),
    ("X-Frame-Options", "DENY"),
    ("Referrer-Policy", "no-referrer"),
    ("Permissions-Policy", "accelerometer=(), camera=(), geolocation=(), gyroscope=(), "
                           "microphone=(), payment=(), usb=(), interest-cohort=()"),
    ("Cross-Origin-Opener-Policy", "same-origin"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
    ("Cache-Control", "no-store"),
]
# Sent instead of the default policy on responses that carry Response.csp:
# the operator console (behind a session) may load its own script.
CONSOLE_CSP = ("default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'self'; "
               "img-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")

HTML = "text/html; charset=utf-8"
TEXT = "text/plain; charset=utf-8"
JSON = "application/json"

# Routes: exact path -> (template, allowed methods). GET implies HEAD.
EXACT_ROUTES: Dict[str, Tuple[str, Tuple[str, ...]]] = {
    "/": ("/", ("GET",)),
    "/pricing": ("/pricing", ("GET",)),
    "/docs": ("/docs", ("GET",)),
    "/status": ("/status", ("GET",)),
    "/login": ("/login", ("GET", "POST")),
    "/logout": ("/logout", ("POST",)),
    "/static/app.css": ("/static/app.css", ("GET",)),
    "/robots.txt": ("/robots.txt", ("GET",)),
    "/sitemap.xml": ("/sitemap.xml", ("GET",)),
    "/llms.txt": ("/llms.txt", ("GET",)),
    "/.well-known/security.txt": ("/.well-known/security.txt", ("GET",)),
    "/openapi.json": ("/openapi.json", ("GET",)),
    "/swagger.json": ("/swagger.json", ("GET",)),
    "/.env": ("/.env", ("GET",)),
    "/.git/config": ("/.git/config", ("GET",)),
    "/config.json": ("/config.json", ("GET",)),
    "/admin": ("/admin", ("GET", "POST")),
    "/api/v1/status": ("/api/v1/status", ("GET",)),
    "/api/v1/auth/login": ("/api/v1/auth/login", ("POST",)),
    "/api/v1/users": ("/api/v1/users", ("GET", "POST")),
    "/api/v1/keys": ("/api/v1/keys", ("GET", "POST")),
    "/api/v1/admin/export": ("/api/v1/admin/export", ("GET", "POST")),
    "/graphql": ("/graphql", ("GET", "POST")),
}
USER_ID_RE = re.compile(r"^/api/v1/users/([^/]{1,64})$")
DST = {"/login": "auth", "/api/v1/auth/login": "auth", "/admin": "auth", "/logout": "auth",
       "/.env": "config", "/.git/config": "config", "/config.json": "config",
       "/api/v1/admin/export": "export", "/api/v1/keys": "identity",
       "/api/v1/users": "identity", "/api/v1/users/{id}": "identity"}
# Request bodies of these routes carry secrets (password, AbuseIPDB key) and
# are never sampled into SQLite.
NO_BODY_SAMPLE_ROUTES = frozenset({"/login", "/console/integrations"})
_REDACT_COOKIES_RE = re.compile(r"((?:^|;)\s*__Host-(?:sid|pre)=)[^;]*")


class Response:
    def __init__(self, status: int, body: bytes = b"", ctype: str = TEXT,
                 headers: Optional[List[Tuple[str, str]]] = None, csp: Optional[str] = None) -> None:
        self.status = status
        self.body = body
        self.ctype = ctype
        self.headers = headers or []
        self.csp = csp  # replaces the default Content-Security-Policy when set


def _fixed(status: int, text: str) -> Response:
    return Response(status, (text + "\n").encode("ascii"), TEXT)


def _json(status: int, obj: Any, headers: Optional[List[Tuple[str, str]]] = None) -> Response:
    return Response(status, json.dumps(obj).encode("utf-8"), JSON, headers)


def parse_cookies(header: Optional[str]) -> Dict[str, str]:
    """Only the two cookie names this app sets, only well-formed values."""
    out: Dict[str, str] = {}
    if not header or len(header) > 4096:
        return out
    for part in header.split(";"):
        name, _, value = part.strip().partition("=")
        if name in (PRE_COOKIE, SESSION_COOKIE) and COOKIE_VALUE_RE.match(value):
            out[name] = value
    return out


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 10

    # -- quiet: everything goes to SQLite instead -------------------------------
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        return

    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        return

    def version_string(self) -> str:
        return self.server.app.cfg.server_header

    # -- the request cycle ------------------------------------------------------
    def setup(self) -> None:
        super().setup()
        self.ctx: Dict[str, Any] = {}
        self.tls_info: Dict[str, Any] = dict(getattr(self.server.local, "tls", None) or {})
        self.plain_on_tls: bool = bool(getattr(self.server.local, "plain_on_tls", False))

    def send_error(self, code: int, message: Optional[str] = None, explain: Optional[str] = None) -> None:
        """Fixed body, never the client's input."""
        self.close_connection = True
        self._send(Response(code, b"Bad request\n" if code < 500 else b"Error\n", TEXT), head=False)

    def handle_one_request(self) -> None:
        self.close_connection = True
        self.t0 = time.monotonic()
        self.ts = time.time()
        self.command = None
        self.request_version = "HTTP/0.9"
        self.raw_requestline = b""
        self.requestline = ""
        self.resp_status = 0
        self.resp_bytes = 0
        self.body = b""
        try:
            self.raw_requestline = self.rfile.readline(MAX_REQUEST_LINE + 1)
        except (socket.timeout, OSError):
            self.server.app.record_connection(self.server, self.client_address, "timeout", None, b"")
            return
        if not self.raw_requestline:
            self.server.app.record_connection(self.server, self.client_address, "empty", None, b"")
            return
        if len(self.raw_requestline) > MAX_REQUEST_LINE:
            self.request_version = "HTTP/1.1"
            self._send(_fixed(414, "URI too long"), head=False)
            self._record_malformed()
            return
        try:
            ok = self.parse_request()
        except Exception:  # noqa: BLE001 - anything odd is a malformed request
            ok = False
            if not self.resp_status:
                self.send_error(400)
        if not ok:
            self._record_malformed()
            return
        self.close_connection = True
        try:
            self._dispatch()
        except (socket.timeout, ConnectionError, OSError):
            pass
        except Exception as exc:  # noqa: BLE001 - never let a bug kill the thread silently
            print(f"handler error: {exc!r}", file=sys.stderr)
            if not self.resp_status:
                self._send(_fixed(500, "Error"), head=False)
        try:
            self.wfile.flush()
        except OSError:
            pass
        self._record()

    # -- sending -------------------------------------------------------------
    def _send(self, resp: Response, head: bool) -> None:
        if self.resp_status:
            return
        self.resp_status = resp.status
        self.resp_bytes = len(resp.body)
        try:
            self.send_response(resp.status)
            self.send_header("Content-Type", resp.ctype)
            self.send_header("Content-Length", str(len(resp.body)))
            self.send_header("Connection", "close")
            for k, v in SECURITY_HEADERS:
                if k == "Content-Security-Policy" and resp.csp:
                    v = resp.csp
                self.send_header(k, v)
            for k, v in resp.headers:
                self.send_header(k, v)
            self.end_headers()
            if not head:
                self.wfile.write(resp.body)
        except OSError:
            pass

    # -- reading the body ------------------------------------------------------
    def _read_body(self, cap: int) -> None:
        te = self.headers.get("Transfer-Encoding")
        cl = self.headers.get("Content-Length")
        self.ctx["content_length"] = (cl or "")[:32] or None
        if te or not cl:
            if te:
                self.ctx["content_length"] = "te:" + te[:28]
            return
        if not cl.isdigit() or len(cl) > 12:
            return
        n = int(cl)
        if n > MAX_DECLARED_BODY:
            return
        try:
            self.body = self.rfile.read(min(n, cap))
        except (socket.timeout, OSError):
            self.body = b""

    # -- routing --------------------------------------------------------------
    def _route(self) -> Tuple[str, Tuple[str, ...]]:
        path = self.ctx["path"]
        if self.command == "CONNECT" or path.startswith(("http://", "https://")):
            return "/{proxy}", ()
        if path in EXACT_ROUTES:
            return EXACT_ROUTES[path]
        if path == "/console" or path.startswith("/console/"):
            from .console import router
            return router.route_for(path)
        if USER_ID_RE.match(path):
            return "/api/v1/users/{id}", ("GET",)
        return "/{unmatched}", ("GET", "POST")

    def _dispatch(self) -> None:
        app = self.server.app
        raw = self.path or ""
        path, _, query = raw.partition("?")
        query = query.partition("#")[0]
        self.ctx.update(path=path, query=query)
        route, methods = self._route()
        self.ctx["route"] = route
        cap = LOGIN_BODY_MAX + 1 if route == "/login" else MAX_BODY_READ
        self._read_body(cap)
        self._auth_signals()
        head = self.command == "HEAD"
        method = "GET" if head else self.command

        if self.plain_on_tls:
            return self._send(_fixed(400, "The plain HTTP request was sent to HTTPS port"), head)
        if route == "/{proxy}":
            return self._send(_fixed(400, "Bad request"), head)
        if route.startswith("/console"):
            # The router checks the session before the method, so strangers
            # learn nothing about which console routes exist.
            from .console import router
            return self._send(router.dispatch(self, route, method), head)
        if methods and method not in methods:
            allow = ", ".join(methods + (("HEAD",) if "GET" in methods else ()))
            return self._send(Response(405, b"Method not allowed\n", TEXT, [("Allow", allow)]), head)

        site = app.cfg.site_name
        cid = app.canary_id
        if route == "/":
            return self._send(Response(200, site_pages.landing(site), HTML), head)
        if route == "/pricing":
            return self._send(Response(200, site_pages.pricing(site), HTML), head)
        if route == "/docs":
            return self._send(Response(200, site_pages.docs(site), HTML), head)
        if route == "/status":
            return self._send(Response(200, site_pages.status(site), HTML), head)
        if route == "/static/app.css":
            return self._send(Response(200, site_pages.CSS, "text/css; charset=utf-8"), head)
        if route == "/robots.txt":
            return self._send(Response(200, pages.ROBOTS), head)
        if route == "/sitemap.xml":
            return self._send(Response(200, pages.SITEMAP, "application/xml"), head)
        if route == "/llms.txt":
            return self._send(Response(200, pages.llms_txt(site), "text/markdown; charset=utf-8"), head)
        if route == "/.well-known/security.txt":
            return self._send(Response(200, pages.SECURITY_TXT), head)
        if route in ("/openapi.json", "/swagger.json"):
            return self._send(Response(200, pages.openapi(site), JSON), head)
        if route == "/.env":
            return self._send(Response(200, pages.dotenv(cid)), head)
        if route == "/.git/config":
            return self._send(Response(200, pages.git_config(cid)), head)
        if route == "/config.json":
            return self._send(Response(200, pages.config_json(cid), JSON), head)
        if route == "/admin":
            return self._send(Response(401, b"Unauthorized\n", TEXT,
                                       [("WWW-Authenticate", 'Basic realm="Restricted"')]), head)
        if route == "/api/v1/status":
            return self._send(_json(200, {"status": "ok", "version": "2.3.1"}), head)
        if route == "/api/v1/auth/login":
            self._decoy_login_user()
            return self._send(_json(401, {"error": "invalid_credentials"}), head)
        if route in ("/api/v1/users", "/api/v1/users/{id}", "/api/v1/keys",
                     "/api/v1/admin/export", "/graphql"):
            return self._send(self._decoy_api(route), head)
        if route == "/login":
            return self._send(self._login(method), head)
        if route == "/logout":
            return self._send(self._logout(), head)
        return self._send(_fixed(404, "Not found"), head)

    # -- decoys --------------------------------------------------------------
    def _auth_signals(self) -> None:
        """auth outcome and attempted user from Authorization, and canary use."""
        app = self.server.app
        authz = self.headers.get("Authorization") or ""
        auth = "none"
        if authz:
            auth = "failed"
            scheme, _, cred = authz.partition(" ")
            if scheme.lower() == "basic":
                try:
                    user = base64.b64decode(cred.strip()[:512], validate=True).decode("utf-8")
                    self.ctx["attempted_user"] = safe_username(user.partition(":")[0])
                except (ValueError, UnicodeDecodeError):
                    pass
        hay = [self.raw_requestline.decode("latin-1")] + [v for _, v in self.headers.items()]
        hay.append(self.body.decode("latin-1"))
        if any(app.canary_id in h for h in hay):
            self.ctx["canary"] = "replayed"
            auth = "forged"
        self.ctx["auth"] = auth

    def _decoy_login_user(self) -> None:
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        user = None
        try:
            if ctype == "application/json":
                data = json.loads(self.body.decode("utf-8"))
                if isinstance(data, dict):
                    user = data.get("username") or data.get("email") or data.get("user")
            elif ctype == "application/x-www-form-urlencoded":
                from urllib.parse import parse_qs
                q = parse_qs(self.body.decode("utf-8"), max_num_fields=20)
                user = (q.get("username") or q.get("email") or q.get("user") or [None])[0]
        except (ValueError, UnicodeDecodeError):
            user = None
        if isinstance(user, str):
            self.ctx["attempted_user"] = safe_username(user)
        if self.ctx.get("auth") == "none":
            self.ctx["auth"] = "failed"

    def _decoy_api(self, route: str) -> Response:
        if self.ctx.get("canary") == "replayed":
            if route in ("/api/v1/users", "/api/v1/users/{id}"):
                return Response(200, pages.fake_users(self.server.app.canary_id), JSON)
            return _json(403, {"error": "insufficient_scope"})
        if self.headers.get("Authorization"):
            return _json(401, {"error": "invalid_token"},
                         [("WWW-Authenticate", 'Bearer error="invalid_token"')])
        if route == "/graphql":
            return _json(401, {"errors": [{"message": "Unauthorized"}]})
        return _json(401, {"error": "missing_token"}, [("WWW-Authenticate", "Bearer")])

    # -- operator login --------------------------------------------------------
    @property
    def is_tls(self) -> bool:
        return self.server.listener_name == "https"

    def _cookie(self, name: str, value: str, max_age: int) -> Tuple[str, str]:
        return ("Set-Cookie", f"{name}={value}; Path=/; Secure; HttpOnly; SameSite=Strict; "
                              f"Max-Age={max_age}")

    def _login_page(self, status: int, error: bool, notice: str = "") -> Response:
        app = self.server.app
        headers: List[Tuple[str, str]] = []
        if self.is_tls and app.auth is not None:
            pre = new_token()
            headers.append(self._cookie(PRE_COOKIE, pre, 1800))
            csrf = app.auth.csrf_for(pre)
        else:
            csrf = new_token()  # never valid: over plain HTTP nothing is accepted
        return Response(status, site_pages.login(app.cfg.site_name, csrf, error, notice), HTML, headers)

    def _login(self, method: str) -> Response:
        app = self.server.app
        ip = self.client_address[0]
        if method == "GET":
            return self._login_page(200, False)
        self.ctx["dst_auth"] = True
        if self.ctx.get("auth") == "none":
            self.ctx["auth"] = "failed"
        fields = parse_login_body(self.body, self.headers.get("Content-Type"))
        if fields:
            self.ctx["attempted_user"] = fields["username"]
        if not self.is_tls or app.auth is None:
            if app.auth is not None:
                app.auth.record_failed_form(ip)
            return self._login_page(401, True)
        auth = app.auth
        if auth.locked(ip):
            return self._login_page(429, False, "Too many attempts. Try again later.")
        cookies = parse_cookies(self.headers.get("Cookie"))
        site = (self.headers.get("Sec-Fetch-Site") or "none").lower()
        if (fields is None or site not in ("same-origin", "none")
                or not auth.csrf_ok(cookies.get(PRE_COOKIE), fields["csrf"])):
            auth.record_failed_form(ip)
            return self._login_page(401, True)
        outcome = auth.attempt(ip, fields["username"], fields["password"])
        fields["password"] = ""
        if outcome == "ok":
            token = auth.new_session(ip)
            self.ctx["auth"] = "ok"
            self.ctx["user"] = fields["username"]
            self.ctx["actor"] = "op-" + hashlib.sha256(token.encode()).hexdigest()[:12]
            return Response(303, b"", TEXT, [
                ("Location", "/console"),
                self._cookie(SESSION_COOKIE, token, SESSION_ABSOLUTE_S),
                self._cookie(PRE_COOKIE, "", 0)])
        if outcome in ("locked", "busy"):
            return self._login_page(429, False, "Too many attempts. Try again later.")
        return self._login_page(401, True)

    def _session(self) -> Optional[str]:
        app = self.server.app
        if not self.is_tls or app.auth is None:
            return None
        token = parse_cookies(self.headers.get("Cookie")).get(SESSION_COOKIE)
        th = app.auth.session_valid(token, self.client_address[0])
        if th:
            self.ctx["operator"] = True
            self.ctx["auth"] = "ok"
            self.ctx["user"] = app.auth.username
            self.ctx["actor"] = "op-" + th[:12]
        return th

    def _console_csrf(self, th: str) -> str:
        key = self.server.app.auth.csrf_key
        return base64.urlsafe_b64encode(
            hmac.new(key, b"console:" + th.encode("ascii"), hashlib.sha256).digest()
        ).rstrip(b"=").decode("ascii")

    def _console(self) -> Response:
        if not self.is_tls:
            return _fixed(404, "Not found")
        th = self._session()
        if not th:
            return Response(303, b"", TEXT, [("Location", "/login")])
        app = self.server.app
        stats = app.store.stats(time.time() - 86400)
        recent = app.store.recent(100)
        return Response(200, pages.console(app.cfg.site_name, self._console_csrf(th),
                                           stats, recent, app.info()), HTML, csp=CONSOLE_CSP)

    def _logout(self) -> Response:
        if not self.is_tls:
            return _fixed(404, "Not found")
        th = self._session()
        if not th:
            return Response(303, b"", TEXT, [("Location", "/login")])
        fields = None
        ctype = (self.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        if ctype == "application/x-www-form-urlencoded" and len(self.body) <= 256:
            from urllib.parse import parse_qsl
            try:
                fields = dict(parse_qsl(self.body.decode("ascii"), strict_parsing=True,
                                        max_num_fields=1))
            except (ValueError, UnicodeDecodeError):
                fields = None
        if not fields or not hmac.compare_digest(fields.get("csrf", ""), self._console_csrf(th)):
            return _fixed(403, "Forbidden")
        self.server.app.auth.end_session(th)
        return Response(303, b"", TEXT, [("Location", "/login"),
                                         self._cookie(SESSION_COOKIE, "", 0)])

    # -- recording ------------------------------------------------------------
    def _headers_list(self) -> List[List[str]]:
        out: List[List[str]] = []
        total = 0
        if getattr(self, "headers", None) is None:
            return out
        for k, v in self.headers.items():
            v = str(v)
            if str(k).lower() == "cookie":  # session and login tokens never stored
                v = _REDACT_COOKIES_RE.sub(r"\1redacted", v)
            item = [str(k)[:256], v[:HEADER_VALUE_MAX]]
            total += len(item[0]) + len(item[1])
            if total > HEADERS_TOTAL_MAX:
                out.append(["x-honeypot-truncated", "1"])
                break
            out.append(item)
        return out

    def _record_malformed(self) -> None:
        self.ctx.setdefault("route", "/{malformed}")
        self.ctx.setdefault("path", self.raw_requestline[:512].decode("latin-1").rstrip("\r\n"))
        self.ctx["malformed"] = True
        self._record()

    def _record(self) -> None:
        try:
            self.server.app.record_request(self)
        except Exception as exc:  # noqa: BLE001
            print(f"record error: {exc!r}", file=sys.stderr)
