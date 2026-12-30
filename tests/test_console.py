"""Operator console: router, pages, assets, integrations, CSP, hostile and empty data.

The first group runs real listeners (HTTP and TLS on random local ports) with
an operator session. The unit tests at the end need only honeypot.console.router.
"""

from __future__ import annotations

import http.client
import json
import os
import pathlib
import re
import socket
import ssl
import time
from urllib.parse import urlencode

import pytest

from honeypot.console import router

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DASHES = {chr(0x2014), chr(0x2013)}
DOCS = "https://cygnenoir-cyber.github.io/isolated-cloud-honeypot/"
KEY = "0123456789abcdef" * 5  # 80 hex characters, the AbuseIPDB key shape; not a real key

PAGES = ["/console", "/console/feed", "/console/map", "/console/ips", "/console/canaries",
         "/console/logins", "/console/integrations", "/console/settings",
         "/console/ip/198.51.100.23"]
APIS = ["/console/api/summary", "/console/api/requests", "/console/api/map",
        "/console/api/intel/status", "/console/api/ip/198.51.100.23"]
ASSETS = {"/console/assets/console.css": "text/css; charset=utf-8",
          "/console/assets/console.js": "text/javascript; charset=utf-8",
          "/console/assets/honeypot.svg": "image/svg+xml",
          "/console/assets/cygne.png": "image/png"}

CTX = ssl.create_default_context()
CTX.check_hostname = False
CTX.verify_mode = ssl.CERT_NONE


class FakeBucket:
    """The four-method bucket client from Task 1, in memory."""

    def __init__(self) -> None:
        self.objects = {}
        self.deleted = []

    def put(self, key, body, content_type="application/gzip"):
        self.objects[key] = bytes(body)

    __call__ = put

    def get(self, key, etag=None):
        if key not in self.objects:
            return None
        return self.objects[key], "etag-" + str(len(self.objects[key]))

    def list(self, prefix, start_after="", max_keys=1000):
        return sorted(k for k in self.objects if k.startswith(prefix) and k > start_after)[:max_keys]

    def delete(self, key):
        self.deleted.append(key)
        self.objects.pop(key, None)


@pytest.fixture
def app(tmp_path, tls_files, operator_secret):
    from honeypot.auth import OperatorAuth
    from honeypot.config import Config
    from honeypot.server import App
    from honeypot.store import Store

    cert, key = tls_files
    cfg = Config({
        "target": "honeypot-test", "env": "test",
        "account_id": "000000000000", "region": "eu-north-1", "instance_id": "i-test",
        "bind": "127.0.0.1", "http_port": 0, "https_port": 0, "tls_cert": cert, "tls_key": key,
        "db_path": str(tmp_path / "captures.db"), "credential_path": "",
        "persona_seed": "c4n4ryC4n4ry", "log_destination": "regional", "regional_bucket": "regional",
        "sink": "local", "local_dir": str(tmp_path / "out"),
    })
    store = Store(cfg.db_path)
    op = OperatorAuth(store, operator_secret["username"], operator_secret["hash"])
    fake = FakeBucket()
    a = App(cfg, bucket_factory=lambda name: fake, auth=op, store=store)
    a.start()
    a.http_port = a.listeners[0].server_address[1]
    a.https_port = a.listeners[1].server_address[1]
    a.fake_bucket = fake
    yield a
    for lst in a.listeners:
        lst.shutdown()
        lst.server_close()


def req(app, method, path, body=None, headers=None, tls=True):
    if tls:
        c = http.client.HTTPSConnection("127.0.0.1", app.https_port, context=CTX, timeout=15)
    else:
        c = http.client.HTTPConnection("127.0.0.1", app.http_port, timeout=15)
    c.request(method, path, body=body, headers=headers or {})
    r = c.getresponse()
    data = r.read()
    c.close()
    return r, data


def raw(app, payload: bytes) -> bytes:
    s = socket.create_connection(("127.0.0.1", app.http_port), timeout=10)
    s.sendall(payload)
    out = b""
    while True:
        try:
            d = s.recv(65536)
        except (socket.timeout, ConnectionError):
            break
        if not d:
            break
        out += d
    s.close()
    return out


def session(app, password):
    r, d = req(app, "GET", "/login")
    pre = r.getheader("Set-Cookie").split(";")[0]
    csrf = re.search(rb'name="csrf" value="([^"]+)"', d).group(1).decode()
    form = urlencode({"username": "op-tester", "password": password, "csrf": csrf})
    r, _ = req(app, "POST", "/login", form, {"Content-Type": "application/x-www-form-urlencoded",
                                             "Cookie": pre})
    assert r.status == 303
    name = app.persona.session_cookie
    sid = re.search(re.escape(name) + "=([^;]+)", " ".join(v for k, v in r.getheaders()
                                                           if k == "Set-Cookie")).group(1)
    return {"Cookie": name + "=" + sid}


def get(app, cookie, path):
    return req(app, "GET", path, headers=dict(cookie))


def settle():
    time.sleep(0.3)  # the handler thread records after the response


def add_row(store, **kw):
    row = {"ts": time.time(), "listener": "https", "src_ip": "198.51.100.23", "src_port": 40000,
           "method": "GET", "path": "/", "query": None, "route": "/", "http_version": "HTTP/1.1",
           "host": None, "host_kind": "none", "user_agent": "curl/8.5.0", "ua_class": "script",
           "ua_family": "curl", "headers_json": "[]", "status": 200, "resp_bytes": 10,
           "latency_ms": 1.0, "auth": "none", "operator": 0}
    row.update(kw)
    return store.add_request(row)


def add_geo(store, ip, cc, name, city, lat, lon, asn=64500, org="Example Net"):
    store.upsert_geo(ip, {"country_code": cc, "country_name": name, "city": city, "lat": lat,
                          "lon": lon, "asn": asn, "as_org": org}, time.time())


def add_intel(store, ip, score):
    store.upsert_intel(ip, {"score": score, "total_reports": 12, "distinct_users": 5,
                            "last_reported": "2026-12-16T10:00:00+00:00", "isp": "Example ISP",
                            "usage_type": "Data Center/Web Hosting/Transit", "domain": "example.net",
                            "country_code": "NL", "is_tor": 0, "is_whitelisted": 0,
                            "checked_at": time.time()})


def seed(app):
    s = app.store
    add_row(s, src_ip="198.51.100.23", path="/.env", ua_class="scanner", user_agent="zgrab/0.x")
    add_row(s, src_ip="203.0.113.77", path="/api/v1/users/1", status=401)
    add_row(s, src_ip="192.0.2.144", method="POST", path="/login", route="/login", status=401,
            auth="failed", attempted_user="admin")
    add_row(s, src_ip="198.51.100.9", path="/api/v1/users", route="/api/v1/users", auth="forged",
            canary="replayed", canary_label="APITOKEN",
            headers_json=json.dumps([["Authorization",
                                      "Bearer CANARY-c4n4ryC4n4ry-APITOKEN-NOT-A-SECRET"]]))
    add_geo(s, "198.51.100.23", "CN", "China", "Beijing", 39.9, 116.4, 4134, "Chinanet")
    add_geo(s, "203.0.113.77", "US", "United States", "Ashburn", 39.0, -77.5, 14618, "Amazon")
    add_geo(s, "192.0.2.144", "NL", "Netherlands", "Amsterdam", 52.4, 4.9)
    add_intel(s, "198.51.100.23", 100)
    add_intel(s, "203.0.113.77", 40)
    add_intel(s, "192.0.2.144", 5)


def assert_clean_html(body: bytes):
    text = body.decode("utf-8")
    assert not re.search(r"<[^>]*\sstyle\s*=", text), "inline style attribute"
    assert not re.search(r"<[^>]*\son[a-z]+\s*=", text, re.IGNORECASE), "inline event handler"
    scripts = re.findall(r"<script\b[^>]*>", text, re.IGNORECASE)
    assert scripts == ['<script src="/console/assets/console.js" defer>'], scripts
    assert DASHES.isdisjoint(text)
    assert "open source" not in text.lower()


# ---------------------------------------------------------------------------
# End to end
# ---------------------------------------------------------------------------

def test_pages_need_session(app):
    from honeypot.handler import CONSOLE_CSP
    _, missing = req(app, "GET", "/no-such-page")  # the console looks like nothing at all
    for path in PAGES:
        r, d = req(app, "GET", path)
        assert r.status == 404 and r.getheader("Location") is None and d == missing, path
        r, d = req(app, "GET", path, tls=False)
        assert r.status == 404, path
    for path in ("/console/integrations", "/console/integrations/remove"):
        r, d = req(app, "POST", path, "csrf=x&key=" + KEY,
                   {"Content-Type": "application/x-www-form-urlencoded"})
        assert r.status == 404 and r.getheader("Location") is None and d == missing, path
    assert "intel/config/abuseipdb.json" not in app.fake_bucket.objects
    for path in APIS + list(ASSETS) + ["/console/assets/nothing.js", "/console/whatever"]:
        r, d = req(app, "GET", path)
        assert r.status == 404 and r.getheader("Location") is None and d == missing, path
        assert r.getheader("Content-Security-Policy") != CONSOLE_CSP, path
        blob = d + "".join(f"{k}:{v}" for k, v in r.getheaders()).encode()
        for word in (b"honeypot", b"Honeypot", b"cygne", b"Cygne", b"/console/assets/"):
            assert word not in blob, (path, word)
    # a forged session cookie changes nothing
    r, _ = req(app, "GET", "/console/api/summary", headers={"Cookie": app.persona.session_cookie + "=" + "B" * 43})
    assert r.status == 404
    r, d = req(app, "PUT", "/console/whatever")
    other, other_d = req(app, "PUT", "/no-such-page")
    assert (r.status, r.getheader("Allow"), d) == (other.status, other.getheader("Allow"), other_d)


def test_pages_render_with_session(app, operator_secret):
    from honeypot import __version__
    from honeypot.handler import CONSOLE_CSP
    seed(app)
    cookie = session(app, operator_secret["password"])
    for path in PAGES:
        r, d = get(app, cookie, path)
        assert r.status == 200, path
        assert r.getheader("Content-Security-Policy") == CONSOLE_CSP, path
        assert r.getheader("Content-Type") == "text/html; charset=utf-8"
        text = d.decode("utf-8")
        for needle in ("Isolated Cloud Honeypot " + __version__, DOCS, "Made by", "Cygne Noir Cyber",
                       "cygnenoircyber.com", "https://cygnenoircyber.com", "IP geolocation by DB-IP",
                       "https://db-ip.com", "/console/assets/cygne.png", "/console/assets/honeypot.svg",
                       "Operator console", 'action="/logout"'):
            assert needle in text, (path, needle)
        assert_clean_html(d)
    for path in APIS:
        r, d = get(app, cookie, path)
        assert r.status == 200, path
        assert r.getheader("Content-Security-Policy") == CONSOLE_CSP
        assert r.getheader("Content-Type") == "application/json"
        assert r.getheader("Cache-Control") == "no-store"
        json.loads(d)
    _, d = get(app, cookie, "/console/canaries")
    assert b"APITOKEN" in d and b"/.env" in d
    _, d = get(app, cookie, "/console/logins")
    assert b"admin" in d
    _, d = get(app, cookie, "/console/ips")
    assert b"198.51.100.23" in d and b"Chinanet" in d
    _, d = get(app, cookie, "/console/feed?band=high")
    assert b"198.51.100.23" in d and b"203.0.113.77" not in d
    # the decoy site keeps its own policy
    r, _ = req(app, "GET", "/")
    assert r.getheader("Content-Security-Policy") != CONSOLE_CSP


def test_attacker_strings_escaped(app, operator_secret):
    ua = b'Mozilla" onmouseover="alert(2)" </svg><script>alert(2)</script>'
    raw(app, b"GET /<script>alert(1)</script>?q=" + b"A" * 4000 + b" HTTP/1.1\r\nHost: x\r\n"
        b"User-Agent: " + ua + b"\r\n\r\n")
    raw(app, b"GET /\xff\xfe\xfd/bytes HTTP/1.1\r\nHost: x\r\nUser-Agent: \xc3\x28\xff\r\n\r\n")
    add_row(app.store, src_ip="198.51.100.66", path="/<script>alert(4)</script>",
            user_agent=ua.decode("latin-1"))
    add_geo(app.store, "198.51.100.66", "DE", 'Ger"many</title>', "</svg><script>alert(3)</script>",
            50.1, 8.7, 3320, "<b>org</b>")
    add_intel(app.store, "198.51.100.66", 90)
    settle()
    cookie = session(app, operator_secret["password"])
    for path in ("/console", "/console/feed", "/console/map", "/console/ips",
                 "/console/ip/198.51.100.66", "/console/ip/127.0.0.1"):
        r, d = get(app, cookie, path)
        assert r.status == 200, path
        assert b"<script>alert" not in d and b"<b>org</b>" not in d, path
        assert d.count(b"<svg") == d.count(b"</svg>"), path
        assert_clean_html(d)
    _, d = get(app, cookie, "/console/feed")
    assert b"&lt;script&gt;alert(1)&lt;/script&gt;" in d
    r, d = get(app, cookie, "/console/api/requests?limit=200")
    assert r.status == 200 and b"<script>" not in d and b"</svg>" not in d
    paths = [row.get("path") for row in json.loads(d)["rows"]]
    assert "/<script>alert(1)</script>" in paths
    r, d = get(app, cookie, "/console/api/ip/198.51.100.66")
    assert r.status == 200 and b"<script>" not in d
    assert "</svg><script>alert(3)</script>" in json.dumps(json.loads(d))


def test_empty_store_everywhere_200(app, operator_secret):
    assert app.geo is None  # no location databases on this instance
    cookie = session(app, operator_secret["password"])
    for path in PAGES + APIS + ["/console/ip/2001:db8::99", "/console/api/ip/192.0.2.1",
                                "/console/map?range=30d", "/console/feed?country=ZZ",
                                "/console/api/requests?after=999999&limit=1"]:
        r, d = get(app, cookie, path)
        assert r.status == 200, (path, d[:200])
    _, d = get(app, cookie, "/console/integrations")
    assert b"AbuseIPDB API key" in d


def test_ipv6_and_mapped(app, operator_secret):
    add_row(app.store, src_ip="2001:db8::1", path="/v6-marker")
    add_row(app.store, src_ip="203.0.113.7", path="/v4-marker")
    cookie = session(app, operator_secret["password"])
    r, d = get(app, cookie, "/console/ip/2001:db8::1")
    assert r.status == 200 and b"2001:db8::1" in d
    r, d = get(app, cookie, "/console/ip/2001:0db8:0000::0001")
    assert r.status == 200 and b"2001:db8::1" in d
    r, d = get(app, cookie, "/console/ip/::ffff:203.0.113.7")
    assert r.status == 200 and b"203.0.113.7" in d and b"::ffff:" not in d
    r, d = get(app, cookie, "/console/api/ip/::ffff:203.0.113.7")
    assert r.status == 200 and "203.0.113.7" in json.dumps(json.loads(d))
    r, d = get(app, cookie, "/console/ips?q=::ffff:203.0.113.7")
    assert r.status == 303 and r.getheader("Location") == "/console/ip/203.0.113.7"
    _, d = get(app, cookie, "/console/ips?q=2001:db8")
    assert b"2001:db8::1" in d
    for bad in ("/console/ip/not-an-ip", "/console/ip/999.1.1.1", "/console/api/ip/1.2.3"):
        r, _ = get(app, cookie, bad)
        assert r.status == 400, bad


def test_bad_params_400(app, operator_secret):
    cookie = session(app, operator_secret["password"])
    for path in ("/console?range=2d", "/console/api/summary?range=2d", "/console/api/map?range=1y",
                 "/console?foo=1", "/console/feed?foo=1", "/console/settings?x=1",
                 "/console/feed?band=red", "/console/api/requests?band=red",
                 "/console/api/requests?limit=0", "/console/api/requests?limit=x",
                 "/console/api/requests?after=-1", "/console/api/requests?after=1&after=2",
                 "/console/feed?status=4044", "/console/feed?method=get", "/console/feed?country=USA",
                 "/console/feed?class=hacker", "/console/ips?q=%3Cb%3E",
                 "/console/integrations?done=pwned", "/console/feed?before=x",
                 "/console/api/intel/status?x=1"):
        r, d = get(app, cookie, path)
        assert r.status == 400, path
        assert b"range" not in d and b"band" not in d  # never echo the input
    for path in ("/console?range=1h", "/console/feed?band=high&class=scanner&country=us&method=GET",
                 "/console/feed?band=&class=&status=&method=&country=", "/console/api/requests?after=0&limit=200",
                 "/console/api/summary?range=30d"):
        r, _ = get(app, cookie, path)
        assert r.status == 200, path


def test_operator_rows_excluded(app, operator_secret):
    add_row(app.store, src_ip="198.51.100.99", path="/operator-only-marker", operator=1)
    add_row(app.store, src_ip="198.51.100.98", path="/visitor-marker")
    cookie = session(app, operator_secret["password"])
    for path in ("/console", "/console/feed", "/console/ips"):
        get(app, cookie, path)  # the operator's own requests are recorded with operator = 1
    settle()
    for path in ("/console", "/console/feed", "/console/ips", "/console/api/requests?limit=200"):
        _, d = get(app, cookie, path)
        assert b"/operator-only-marker" not in d and b"198.51.100.99" not in d, path
    _, d = get(app, cookie, "/console/feed")
    assert b"/visitor-marker" in d
    _, d = get(app, cookie, "/console/api/requests?limit=200")
    assert all(not (row.get("path") or "").startswith("/console") for row in json.loads(d)["rows"])
    settle()
    visitors = app.store.query("SELECT COUNT(*) AS n FROM requests WHERE operator = 0")[0]["n"]
    _, d = get(app, cookie, "/console/api/summary?range=1h")
    assert json.loads(d)["requests"] == visitors


def test_integrations_save_and_remove(app, operator_secret):
    cookie = session(app, operator_secret["password"])
    _, d = get(app, cookie, "/console/integrations")
    csrf = re.search(rb'action="/console/integrations".*?name="csrf" value="([^"]+)"', d, re.DOTALL).group(1)
    form = {"Content-Type": "application/x-www-form-urlencoded"}
    form.update(cookie)
    # wrong token: refused, nothing stored
    r, _ = req(app, "POST", "/console/integrations", urlencode({"csrf": "C" * 43, "key": KEY}), form)
    assert r.status == 403
    assert "intel/config/abuseipdb.json" not in app.fake_bucket.objects
    # oversized body: refused
    r, _ = req(app, "POST", "/console/integrations",
               urlencode({"csrf": csrf.decode(), "key": KEY * 8}), form)
    assert r.status == 400
    # malformed key: rejected without echo
    r, d = req(app, "POST", "/console/integrations",
               urlencode({"csrf": csrf.decode(), "key": "not a key <script>"}), form)
    assert r.status == 400 and b"not a key" not in d and b"<script>" not in d
    assert "intel/config/abuseipdb.json" not in app.fake_bucket.objects
    # good key, pasted with a trailing newline
    before = time.time()
    r, d = req(app, "POST", "/console/integrations",
               urlencode({"csrf": csrf.decode(), "key": KEY + "\n"}), form)
    assert r.status == 303 and r.getheader("Location") == "/console/integrations?done=saved"
    assert KEY.encode() not in d
    assert "intel/config/abuseipdb.json" in app.fake_bucket.objects
    assert app.intel_fast_until >= before + 179
    r, d = get(app, cookie, "/console/integrations?done=saved")
    assert r.status == 200 and KEY.encode() not in d and b"Key saved" in d
    r, d = get(app, cookie, "/console/api/intel/status")
    assert KEY.encode() not in d
    # no digest or sample of the key body is stored
    saved = app.store.query("SELECT body_sha256, body_sample FROM requests WHERE route = '/console/integrations' "
                            "AND method = 'POST'")
    assert saved and all(x["body_sha256"] is None and x["body_sample"] is None for x in saved)
    # remove
    r, _ = req(app, "POST", "/console/integrations/remove", urlencode({"csrf": "D" * 43}), form)
    assert r.status == 403 and "intel/config/abuseipdb.json" in app.fake_bucket.objects
    r, _ = req(app, "POST", "/console/integrations/remove", urlencode({"csrf": csrf.decode()}), form)
    assert r.status == 303 and r.getheader("Location") == "/console/integrations?done=removed"
    assert "intel/config/abuseipdb.json" not in app.fake_bucket.objects
    assert "intel/config/abuseipdb.json" in app.fake_bucket.deleted
    # the key never reached SQLite
    settle()
    for name in os.listdir(os.path.dirname(app.cfg.db_path)):
        if name.startswith("captures.db"):
            with open(os.path.join(os.path.dirname(app.cfg.db_path), name), "rb") as fh:
                assert KEY.encode() not in fh.read(), name


def test_map_points_and_colours(app, operator_secret):
    from honeypot.console import queries, worldmap
    s = app.store
    for ip, cc, name, city, lat, lon, score in (
            ("198.51.100.1", "NL", "Netherlands", "Amsterdam", 52.37, 4.89, 92),
            ("198.51.100.2", "NL", "Netherlands", "Amsterdam", 52.31, 4.91, 10),
            ("198.51.100.3", "BR", "Brazil", "Sao Paulo", -23.5, -46.6, 10),
            ("198.51.100.4", "JP", "Japan", "Tokyo", 35.7, 139.7, None)):
        add_row(s, src_ip=ip)
        add_geo(s, ip, cc, name, city, lat, lon)
        if score is not None:
            add_intel(s, ip, score)
    add_row(s, src_ip="198.51.100.5")  # no location: counted, not drawn
    points = queries.map_points(s, time.time() - 3600)
    assert len(points) == 3
    worst = {round(p["lat"]): p["worst_score"] for p in points}
    assert worst[52] == 92 and worst[-24 if -24 in worst else -23] == 10
    svg = worldmap.render(points, "eu-north-1")
    assert "#dc2626" in svg and "#059669" in svg
    assert len(re.findall(r'href="/console/feed\?country=[A-Z]{2}"', svg)) == 3
    assert svg.count("<title>") >= 3
    cookie = session(app, operator_secret["password"])
    r, d = get(app, cookie, "/console/map?range=1h")
    assert r.status == 200 and b"#dc2626" in d and b"Location unknown" in d
    r, d = get(app, cookie, "/console/api/map?range=1h")
    assert r.status == 200 and len(json.loads(d)["points"]) == 3


def test_assets_served_with_session(app, operator_secret):
    cookie = session(app, operator_secret["password"])
    for path, ctype in ASSETS.items():
        r, d = get(app, cookie, path)
        assert r.status == 200 and r.getheader("Content-Type") == ctype, path
        with open(os.path.join(ROOT, "honeypot", "console", "assets", path.rsplit("/", 1)[1]), "rb") as fh:
            assert d == fh.read(), path
    for path in ("/console/assets/../router.py", "/console/assets/pages.py", "/console/assets/x"):
        r, _ = get(app, cookie, path)
        assert r.status == 404, path


# ---------------------------------------------------------------------------
# Unit tests (router only)
# ---------------------------------------------------------------------------

def test_route_for_table():
    expect = {
        "/console": ("/console", ("GET",)), "/console/feed": ("/console/feed", ("GET",)),
        "/console/map": ("/console/map", ("GET",)), "/console/ips": ("/console/ips", ("GET",)),
        "/console/canaries": ("/console/canaries", ("GET",)),
        "/console/logins": ("/console/logins", ("GET",)),
        "/console/settings": ("/console/settings", ("GET",)),
        "/console/integrations": ("/console/integrations", ("GET", "POST")),
        "/console/integrations/remove": ("/console/integrations/remove", ("POST",)),
        "/console/ip/203.0.113.7": ("/console/ip/{ip}", ("GET",)),
        "/console/ip/2001:db8::1": ("/console/ip/{ip}", ("GET",)),
        "/console/api/summary": ("/console/api/summary", ("GET",)),
        "/console/api/requests": ("/console/api/requests", ("GET",)),
        "/console/api/map": ("/console/api/map", ("GET",)),
        "/console/api/intel/status": ("/console/api/intel/status", ("GET",)),
        "/console/api/ip/203.0.113.7": ("/console/api/ip/{ip}", ("GET",)),
        "/console/assets/console.js": ("/console/assets/{file}", ("GET",)),
    }
    for path, want in expect.items():
        assert router.route_for(path) == want, path
    for path in ("/console/", "/console/nope", "/console/ip/", "/console/ip/1.2.3.4/x",
                 "/console/assets/a/b.js", "/console/api/", "/console/api/ip/"):
        assert router.route_for(path)[0] == "/console/{unmatched}", path


def test_parse_params_rules():
    p = router.parse_params("/console/feed", "class=scanner&status=404&method=GET&band=high&country=nl")
    assert p.filters == {"class": "scanner", "status": "404", "method": "GET", "band": "high",
                         "country": "NL"}
    assert router.parse_params("/console", "range=7d").range_s == 7 * 86400
    assert router.parse_params("/console", "").range_key == "24h"
    p = router.parse_params("/console/feed", "before=42&band=unknown&class=")
    assert (p.before, p.filters) == (42, {"band": "unknown"})
    assert router.parse_params("/console/ips", "q=2001:db8").q == "2001:db8"
    assert router.parse_params("/console/integrations", "done=saved").done == "saved"
    for route, query in (("/console", "range=2d"), ("/console", "range=24h&range=1h"),
                         ("/console", "x=1"), ("/console/feed", "range=1h"),
                         ("/console/feed", "band=red"), ("/console/feed", "status=20"),
                         ("/console/feed", "method=Get"), ("/console/feed", "method=GETTINGS"),
                         ("/console/feed", "country=U1"), ("/console/feed", "class=bot"),
                         ("/console/feed", "before=-1"), ("/console", "before=1"),
                         ("/console/ips", "q=1.2.3.4%25"),
                         ("/console/integrations", "done=x"), ("/console", "a" * 3000),
                         ("/console/ip/{ip}", "x=1"), ("/console/feed", "%ff=1")):
        with pytest.raises(router.BadRequest):
            router.parse_params(route, query)


def test_parse_ip_normalises():
    assert router.parse_ip("203.0.113.7") == "203.0.113.7"
    assert router.parse_ip("::ffff:203.0.113.7") == "203.0.113.7"
    assert router.parse_ip("2001:0DB8::0001") == "2001:db8::1"
    assert router.parse_ip("2001%3Adb8%3A%3A1") == "2001:db8::1"
    for bad in ("", "x", "1.2.3", "300.1.1.1", "<script>", "1.2.3.4/24", "a" * 80, "fe80::1%eth0"):
        with pytest.raises(router.BadRequest):
            router.parse_ip(bad)


def test_query_dict_for_the_api():
    assert router.query_dict("after=3&limit=50&band=high") == {"after": "3", "limit": "50", "band": "high"}
    assert router.query_dict("") == {}
    for bad in ("after=1&after=2", "%ff=1", "a=%ff", "x" * 3000):
        with pytest.raises(router.BadRequest):
            router.query_dict(bad)
    assert set(router.API_NAMES.values()) == {"summary", "requests", "map", "ip", "intel_status"}


def test_asset_files_and_script_rules():
    assets = os.path.join(ROOT, "honeypot", "console", "assets")
    with open(os.path.join(assets, "cygne.png"), "rb") as a, \
            open(os.path.join(ROOT, "docs", "superpowers", "specs", "assets", "cygne-logo-96.png"), "rb") as b:
        assert a.read() == b.read()
    with open(os.path.join(assets, "honeypot.svg"), "rb") as a, \
            open(os.path.join(ROOT, "docs", "superpowers", "specs", "assets", "honeypot-logo.svg"), "rb") as b:
        assert a.read().replace(b"\r\n", b"\n") == b.read().replace(b"\r\n", b"\n")
    for name in router.ASSETS:
        assert router.read_asset(name)
    assert router.read_asset("router.py") is None and router.read_asset("../pages.py") is None
    js = pathlib.Path(os.path.join(assets, "console.js")).read_text(encoding="utf-8")
    for banned in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(",
                   "new Function", "setTimeout(\"", "setInterval(\""):
        assert banned not in js, banned
    assert re.findall(r"https?://", js) == ["http://"]  # only the SVG namespace, no remote code
    assert "http://www.w3.org/2000/svg" in js
    assert "/console/api/requests?after=" in js and "/console/api/ip/" in js
    assert "/console/api/summary" in js and "5000" in js and "60000" in js
    assert "visibilityState" in js
    css = pathlib.Path(os.path.join(assets, "console.css")).read_text(encoding="utf-8")
    for colour in ("#f6f7fb", "#fff", "#e6e8ef", "#0f172a", "#64748b", "#4f46e5", "#dc2626",
                   "#d97706", "#059669", "#f36b23"):
        assert colour in css, colour
    assert "@import" not in css and "url(" not in css  # system fonts only, nothing fetched
    for text in (js, css):
        assert DASHES.isdisjoint(text)
