"""End to end: real listeners on random local ports, HTTP and TLS."""

from __future__ import annotations

import glob
import gzip
import http.client
import json
import os
import re
import socket
import sqlite3
import ssl
import time
from urllib.parse import urlencode

import pytest

from honeypot import cygne_access
from honeypot.auth import OperatorAuth
from honeypot.config import Config
from honeypot.handler import SECURITY_HEADERS
from honeypot.server import App
from honeypot.store import Store
from tests.conftest import read_gz_json

MARK = "zq7Rm4rk3r"  # never appears in any page


@pytest.fixture
def app(tmp_path, tls_files, operator_secret):
    cert, key = tls_files
    cfg = Config({
        "site_name": "Acme Data Exchange", "target": "honeypot-test", "env": "test",
        "account_id": "000000000000", "region": "eu-north-1", "instance_id": "i-test",
        "bind": "127.0.0.1", "http_port": 0, "https_port": 0, "tls_cert": cert, "tls_key": key,
        "db_path": str(tmp_path / "captures.db"), "credential_path": "",
        "canary_id": "c4n4ryC4n4ry", "log_destination": "both", "regional_bucket": "regional",
        "central_account_id": "111111111111", "central_region": "us-east-1",
        "sink": "local", "local_dir": str(tmp_path / "out"),
    })
    store = Store(cfg.db_path)
    op = OperatorAuth(store, operator_secret["username"], operator_secret["hash"])
    a = App(cfg, auth=op, store=store)
    a.start()
    a.http_port = a.listeners[0].server_address[1]
    a.https_port = a.listeners[1].server_address[1]
    a.out = str(tmp_path / "out")
    yield a
    for lst in a.listeners:
        lst.shutdown()
        lst.server_close()


CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


def req(app, method, path, body=None, headers=None, tls=False):
    if tls:
        c = http.client.HTTPSConnection("127.0.0.1", app.https_port, context=CTX, timeout=15)
    else:
        c = http.client.HTTPConnection("127.0.0.1", app.http_port, timeout=15)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r, data


def raw(port, payload: bytes, tls=False) -> bytes:
    s = socket.create_connection(("127.0.0.1", port), timeout=10)
    if tls:
        s = CTX.wrap_socket(s)
    s.sendall(payload)
    chunks = []
    while True:
        try:
            d = s.recv(65536)
        except (socket.timeout, ConnectionError):
            break
        if not d:
            break
        chunks.append(d)
    s.close()
    return b"".join(chunks)


def rows(app, sql="SELECT * FROM requests ORDER BY id"):
    time.sleep(0.2)  # the handler thread records after the response
    db = sqlite3.connect(app.cfg.db_path)
    db.row_factory = sqlite3.Row
    out = [dict(r) for r in db.execute(sql)]
    db.close()
    return out


def flush_and_load(app):
    time.sleep(0.2)
    app.batcher.flush(force=True)
    files = glob.glob(os.path.join(app.out, "**", "*.json.gz"), recursive=True)
    return {f: read_gz_json(long_path(f)) for f in files}


def long_path(p):
    return "\\\\?\\" + os.path.abspath(p) if os.name == "nt" else p


def login_session(app, password, username=None):
    r, d = req(app, "GET", "/login", tls=True)
    pre = re.search(r"__Host-pre=([^;]+)", r.getheader("Set-Cookie")).group(1)
    csrf = re.search(rb'name="csrf" value="([^"]+)"', d).group(1).decode()
    form = urlencode({"username": username or "op-tester", "password": password, "csrf": csrf})
    return req(app, "POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded",
                                             "Cookie": "__Host-pre=" + pre}, tls=True)


# ---------------------------------------------------------------------------

PATHS = ["/", "/docs", "/login", "/console", "/robots.txt", "/llms.txt", "/openapi.json",
         "/.env", "/.git/config", "/config.json", "/admin", "/api/v1/status", "/api/v1/users",
         "/api/v1/users/42", "/api/v1/keys", "/api/v1/admin/export", "/graphql",
         "/sitemap.xml", "/.well-known/security.txt", "/static/app.css", "/nothing-here"]


@pytest.mark.parametrize("tls", [False, True])
def test_no_input_is_reflected_and_headers_are_set(app, tls):
    for path in PATHS:
        for method in ("GET", "POST", "PUT"):
            r, d = req(app, method, f"{path}?q={MARK}&{MARK}=1",
                       body=f"username={MARK}&password={MARK}&csrf={MARK}",
                       headers={"User-Agent": MARK, "X-" + MARK: MARK, "Referer": MARK,
                                "Authorization": "Basic " + MARK,
                                "Content-Type": "application/x-www-form-urlencoded"}, tls=tls)
            blob = d + "".join(f"{k}:{v}" for k, v in r.getheaders()).encode()
            assert MARK.encode() not in blob, (method, path)
            got = dict(r.getheaders())
            for k, v in SECURITY_HEADERS:
                assert got.get(k) == v, (path, k)
            assert got.get("Connection") == "close"
            assert got.get("Server") == "nginx"


def test_every_request_is_captured(app):
    req(app, "GET", "/.env?x=1", headers={"User-Agent": "GPTBot/1.2", "X-Odd": "1"})
    req(app, "POST", "/api/v1/auth/login", json.dumps({"username": "admin", "password": "hunter2"}),
        {"Content-Type": "application/json", "User-Agent": "python-requests/2.32"}, tls=True)
    got = rows(app)
    env, api = got[0], got[1]
    assert env["route"] == "/.env" and env["query"] == "x=1" and env["status"] == 200
    assert env["ua_class"] == "ai_crawler" and env["host_kind"] == "ip"
    names = [h[0] for h in json.loads(env["headers_json"])]
    assert "X-Odd" in names and "User-Agent" in names
    assert env["src_ip"] == "127.0.0.1" and env["src_port"] > 0
    assert api["listener"] == "https" and api["ja4"].startswith("t1") and api["tls_version"]
    assert api["attempted_user"] == "admin" and api["auth"] == "failed"
    assert b"hunter2" in api["body_sample"]  # decoy credentials are intel
    assert api["body_sha256"] and api["body_read"] == len(api["body_sample"])


def test_records_validate_and_map_correctly(app, file_validator):
    req(app, "GET", "/", headers={"User-Agent": "curl/8.5.0"})
    req(app, "GET", "/api/v1/users/7?token=secret", headers={"Authorization": "Bearer nope"}, tls=True)
    req(app, "GET", "/wp-login.php")
    files = flush_and_load(app)
    regional = [d for f, d in files.items() if "cygne-app-logs" in f]
    central = [d for f, d in files.items() if "outbox" in f]
    assert len(regional) == 1 and len(central) == 1
    for f, doc in files.items():
        file_validator.validate(doc)
    recs = regional[0]["Records"]
    by_route = {r["additionalEventData"]["cygne"]["route"]: r for r in recs}
    home = by_route["/"]
    assert home["eventName"] == "GET /" and "errorCode" not in home
    assert home["additionalEventData"]["cygne"]["client"] == {"first_party": False, "name": "curl", "kind": "cli"}
    user = by_route["/api/v1/users/{id}"]
    cy = user["additionalEventData"]["cygne"]
    assert cy["path"] == "/api/v1/users/7" and cy["query"] == "token=REDACTED"
    assert cy["auth"] == "failed" and cy["dst"] == "identity" and user["errorCode"] == "401"
    assert cy["tags"]["listener"] == "https" and cy["tags"]["ja4"]
    miss = by_route["/{unmatched}"]
    assert miss["additionalEventData"]["cygne"]["path"] == "/wp-login.php"
    assert all(r["recipientAccountId"] == "000000000000" and r["awsRegion"] == "eu-north-1" for r in recs)
    assert all(r["recipientAccountId"] == "111111111111" and r["awsRegion"] == "us-east-1"
               for r in central[0]["Records"])
    key = [f for f in files if "cygne-app-logs" in f][0]
    rel = os.path.relpath(key, os.path.join(app.out, "regional")).replace(os.sep, "/")
    assert cygne_access.KEY_RE.match(rel), rel


def test_operator_login_over_https(app, operator_secret, file_validator):
    r, d = login_session(app, operator_secret["password"])
    assert r.status == 303 and r.getheader("Location") == "/console"
    cookies = [v for k, v in r.getheaders() if k == "Set-Cookie"]
    sid = re.search(r"__Host-sid=([^;]+)", " ".join(cookies)).group(1)
    assert any("Secure; HttpOnly; SameSite=Strict" in c for c in cookies)
    r, d = req(app, "GET", "/console", headers={"Cookie": "__Host-sid=" + sid}, tls=True)
    assert r.status == 200 and b"Operator console" in d
    # the console is HTTPS-only and session-bound
    r, _ = req(app, "GET", "/console", headers={"Cookie": "__Host-sid=" + sid})
    assert r.status == 404
    r, _ = req(app, "GET", "/console", headers={"Cookie": "__Host-sid=" + "B" * 43}, tls=True)
    assert r.status == 303
    # the password is never stored: not in SQLite, not in any log file
    files = flush_and_load(app)
    for f in glob.glob(os.path.join(app.out, "**", "*.gz"), recursive=True):
        assert operator_secret["password"].encode() not in gzip.decompress(open(long_path(f), "rb").read())
    for f in glob.glob(app.cfg.db_path + "*"):
        assert operator_secret["password"].encode() not in open(f, "rb").read()
    ok = [r for d in files.values() for r in d["Records"]
          if r["additionalEventData"]["cygne"].get("auth") == "ok"
          and r["additionalEventData"]["cygne"]["route"] == "/login"]
    assert ok and ok[0]["additionalEventData"]["cygne"]["user"] == "op-tester"
    assert ok[0]["additionalEventData"]["cygne"]["dst"] == "auth"
    # logout needs the console CSRF token
    r, d = req(app, "GET", "/console", headers={"Cookie": "__Host-sid=" + sid}, tls=True)
    tok = re.search(rb'name="csrf" value="([^"]+)"', d).group(1).decode()
    r, _ = req(app, "POST", "/logout", "csrf=" + "C" * 43,
               {"Cookie": "__Host-sid=" + sid, "Content-Type": "application/x-www-form-urlencoded"}, tls=True)
    assert r.status == 403
    r, _ = req(app, "POST", "/logout", "csrf=" + tok,
               {"Cookie": "__Host-sid=" + sid, "Content-Type": "application/x-www-form-urlencoded"}, tls=True)
    assert r.status == 303
    r, _ = req(app, "GET", "/console", headers={"Cookie": "__Host-sid=" + sid}, tls=True)
    assert r.status == 303


def test_login_over_plain_http_never_succeeds(app, operator_secret):
    r, d = req(app, "GET", "/login")
    assert r.status == 200 and r.getheader("Set-Cookie") is None
    csrf = re.search(rb'name="csrf" value="([^"]+)"', d).group(1).decode()
    form = urlencode({"username": "op-tester", "password": operator_secret["password"], "csrf": csrf})
    r, _ = req(app, "POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded"})
    assert r.status == 401 and r.getheader("Set-Cookie") is None


def test_login_page_bait_and_real_limit(app, operator_secret):
    r, d = req(app, "GET", "/login", tls=True)
    assert b"8 to 16 characters" in d
    pw_input = re.search(rb'<input id="p"[^>]*>', d).group(0)
    assert b"maxlength" not in pw_input
    r, _ = login_session(app, operator_secret["password"] + "x")  # 121 characters
    assert r.status == 401


def test_login_without_csrf_cookie_fails_and_locks(app, operator_secret):
    form = urlencode({"username": "op-tester", "password": operator_secret["password"], "csrf": "A" * 43})
    for _ in range(5):
        r, _ = req(app, "POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded"}, tls=True)
        assert r.status == 401
    r, d = login_session(app, operator_secret["password"])
    assert r.status == 429 and b"Too many attempts" in d


def test_cross_site_post_refused(app, operator_secret):
    r, d = req(app, "GET", "/login", tls=True)
    pre = re.search(r"__Host-pre=([^;]+)", r.getheader("Set-Cookie")).group(1)
    csrf = re.search(rb'name="csrf" value="([^"]+)"', d).group(1).decode()
    form = urlencode({"username": "op-tester", "password": operator_secret["password"], "csrf": csrf})
    r, _ = req(app, "POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded",
                                             "Cookie": "__Host-pre=" + pre,
                                             "Sec-Fetch-Site": "cross-site"}, tls=True)
    assert r.status == 401


def test_console_escapes_captured_data(app, operator_secret):
    evil = "<script>alert(1)</script>"
    req(app, "GET", "/x?a=<img%20src=x%20onerror=alert(1)>", headers={"User-Agent": evil})
    r, _ = login_session(app, operator_secret["password"])
    sid = re.search(r"__Host-sid=([^;]+)", " ".join(v for k, v in r.getheaders() if k == "Set-Cookie")).group(1)
    r, d = req(app, "GET", "/console", headers={"Cookie": "__Host-sid=" + sid}, tls=True)
    assert r.status == 200 and b"<script>alert" not in d and b"<img src=x" not in d
    assert b"&lt;img%20src=x%20onerror=alert(1)&gt;" in d
    r, d = req(app, "GET", "/console/ip/127.0.0.1", headers={"Cookie": "__Host-sid=" + sid}, tls=True)
    assert r.status == 200 and b"<script>alert" not in d
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in d


def test_canary_replay_is_flagged(app):
    r, d = req(app, "GET", "/.env")
    token = re.search(rb"API_TOKEN=(\S+)", d).group(1).decode()
    assert "NOT-A-SECRET" in token and "CANARY" in token
    r, d = req(app, "GET", "/api/v1/users", headers={"Authorization": "Bearer " + token}, tls=True)
    assert r.status == 200 and b"example.invalid" in d
    last = rows(app)[-1]
    assert last["canary"] == "replayed" and last["auth"] == "forged"


def test_method_not_allowed_and_head(app):
    r, d = req(app, "DELETE", "/")
    assert r.status == 405 and r.getheader("Allow") == "GET, HEAD"
    r, d = req(app, "HEAD", "/docs")
    assert r.status == 200 and d == b""
    r, _ = req(app, "PROPFIND", "/admin")
    assert r.status == 405


def test_malformed_and_oversized_and_proxy_requests(app, file_validator):
    out = raw(app.http_port, b"\x00\x01GARBAGE\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 400") or out == b"" or b"Bad request" in out
    out = raw(app.http_port, b"GET /" + b"a" * 9000 + b" HTTP/1.1\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 414")
    out = raw(app.http_port, b"GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 400")
    out = raw(app.http_port, b"CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 400")
    got = rows(app)
    assert {r["route"] for r in got} >= {"/{malformed}", "/{proxy}"}
    files = flush_and_load(app)
    for doc in files.values():
        file_validator.validate(doc)
    names = {r["eventName"] for d in files.values() for r in d["Records"]}
    assert "INVALID /{malformed}" in names and "CONNECT /{proxy}" in names


def test_plain_http_on_tls_port_and_tls_on_http_port(app):
    out = raw(app.https_port, b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
    assert out.startswith(b"HTTP/1.1 400") and b"HTTPS port" in out
    assert rows(app)[-1]["listener"] == "https-plain"
    s = socket.create_connection(("127.0.0.1", app.http_port), timeout=5)
    try:
        CTX.wrap_socket(s, server_hostname="probe.example")
    except (ssl.SSLError, OSError):
        pass
    finally:
        s.close()
    conns = rows(app, "SELECT * FROM connections")
    tls = [c for c in conns if c["kind"] == "tls_on_http"]
    assert tls and tls[0]["ja4"].startswith("t13d") and tls[0]["sni"] == "probe.example"


def test_failed_tls_handshake_is_recorded(app):
    s = socket.create_connection(("127.0.0.1", app.https_port), timeout=5)
    s.sendall(b"\x16\x03\x01\x00\x10" + b"\x01\x00\x00\x0c" + b"\x00" * 12)
    try:
        s.recv(100)
    except OSError:
        pass
    s.close()
    conns = rows(app, "SELECT * FROM connections")
    assert any(c["kind"] == "tls_error" for c in conns)


def test_capture_export(app):
    req(app, "GET", "/robots.txt", headers={"User-Agent": "Googlebot/2.1"})
    rows(app)
    keys = app.export_captures()
    assert keys and all(k.startswith("captures/i-test/") for k in keys)
    path = os.path.join(app.out, "regional", *keys[0].split("/"))
    lines = gzip.decompress(open(long_path(path), "rb").read()).decode().splitlines()
    item = json.loads(lines[0])
    assert item["record_kind"] == "requests" and item["route"] == "/robots.txt"
    assert isinstance(item["headers"], list)
    assert app.export_captures() == []  # nothing new
