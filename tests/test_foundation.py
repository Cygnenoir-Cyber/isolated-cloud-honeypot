"""Foundation of the console redesign: bucket clients, jobs, operator tagging,
console CSP and routing, new store tables."""

from __future__ import annotations

import hashlib
import http.server
import json
import re
import sqlite3
import ssl
import threading
import time
import urllib.parse

import pytest

from honeypot import s3
from honeypot.config import Config
from honeypot.console import router
from honeypot.handler import CONSOLE_CSP, SECURITY_HEADERS
from honeypot.server import App, LocalBucket
from honeypot.store import SCHEMA_SQL, Store, export_lines
from tests.test_app import app, flush_and_load, login_session, req, rows  # noqa: F401

DEFAULT_CSP = dict(SECURITY_HEADERS)["Content-Security-Policy"]


class StaticCreds:
    def get(self):
        return s3.Credentials("AKIDEXAMPLE", "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "TOKEN")


LIST_PAGE = """<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
<IsTruncated>{trunc}</IsTruncated>{token}{contents}</ListBucketResult>"""


def list_page(keys, token=""):
    contents = "".join(f"<Contents><Key>{k}</Key></Contents>" for k in keys)
    tok = f"<NextContinuationToken>{token}</NextContinuationToken>" if token else ""
    return LIST_PAGE.format(trunc="true" if token else "false", token=tok, contents=contents).encode()


@pytest.fixture
def fake_s3(tls_files):
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            return

        def _reply(self, status, body=b"", headers=()):
            self.send_response(status)
            for k, v in headers:
                self.send_header(k, v)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            path, _, query = self.path.partition("?")
            q = dict(urllib.parse.parse_qsl(query))
            seen.append(("GET", path, q, self.headers.get("Authorization"),
                         self.headers.get("If-None-Match")))
            if path == "/" and q.get("list-type") == "2":
                if q.get("continuation-token") == "tok/2":
                    return self._reply(200, list_page(["captures/b.jsonl.gz"]))
                return self._reply(200, list_page(["captures/a.jsonl.gz"], "tok/2"))
            if path == "/intel/status.json":
                if self.headers.get("If-None-Match") == '"v1"':
                    return self._reply(304)
                return self._reply(200, b'{"state":"valid"}', [("ETag", '"v1"')])
            return self._reply(404, b"<Error/>")

        def do_DELETE(self):
            seen.append(("DELETE", self.path, {}, self.headers.get("Authorization"), None))
            self._reply(204)

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), H)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(*tls_files)
    srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield srv.server_address[1], seen
    srv.shutdown()
    srv.server_close()


def test_s3bucket_get_list_delete_signed(fake_s3):
    port, seen = fake_s3
    b = s3.S3Bucket("b-1", "eu-north-1", StaticCreds())
    assert s3.S3Writer is s3.S3Bucket
    b.endpoint = ("127.0.0.1", port)
    b.ssl_context = ssl._create_unverified_context()
    assert b.get("intel/status.json") == (b'{"state":"valid"}', '"v1"')
    assert b.get("intel/status.json", etag='"v1"') is None  # 304
    assert b.get("intel/missing.json") is None  # 404
    assert b.list("captures/", start_after="captures/0") == ["captures/a.jsonl.gz", "captures/b.jsonl.gz"]
    b.delete("intel/config/abuseipdb.json")
    assert [s[0] for s in seen] == ["GET"] * 5 + ["DELETE"]
    assert all(s[3] and s[3].startswith("AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/") for s in seen)
    assert seen[1][4] == '"v1"' and "if-none-match" in seen[1][3]
    first, second = seen[3][2], seen[4][2]
    assert first == {"list-type": "2", "prefix": "captures/", "max-keys": "1000",
                     "start-after": "captures/0"}
    assert second["continuation-token"] == "tok/2"
    assert seen[5][1] == "/intel/config/abuseipdb.json"


def test_canonical_query_sorts_and_encodes():
    assert s3.canonical_query({"prefix": "a b/", "list-type": "2", "continuation-token": "x+y="}) == \
        "continuation-token=x%2By%3D&list-type=2&prefix=a%20b%2F"


def test_localbucket_roundtrip(tmp_path):
    b = LocalBucket(str(tmp_path / "bucket"))
    b.put("captures/i-1/2026/01/02/a.jsonl.gz", b"one")
    b("captures/i-2/2026/01/02/b.jsonl.gz", b"two")  # the old sink call
    b.put("intel/status.json", b"{}", "application/json")
    body, tag = b.get("captures/i-1/2026/01/02/a.jsonl.gz")
    assert body == b"one" and tag == hashlib.sha256(b"one").hexdigest()
    assert b.get("captures/i-1/2026/01/02/a.jsonl.gz", etag=tag) is None
    assert b.get("nope") is None
    assert b.list("captures/") == ["captures/i-1/2026/01/02/a.jsonl.gz",
                                   "captures/i-2/2026/01/02/b.jsonl.gz"]
    assert b.list("captures/", start_after="captures/i-1/2026/01/02/a.jsonl.gz") == \
        ["captures/i-2/2026/01/02/b.jsonl.gz"]
    b.delete("intel/status.json")
    b.delete("intel/status.json")  # missing is fine
    assert b.get("intel/status.json") is None
    with pytest.raises(ValueError):
        b.put("../escape", b"x")


def local_cfg(tmp_path, **kw):
    data = {"target": "honeypot-test", "account_id": "000000000000", "region": "eu-north-1",
            "db_path": str(tmp_path / "c.db"), "credential_path": "", "canary_id": "c4n4ryC4n4ry",
            "sink": "local", "local_dir": str(tmp_path / "out")}
    data.update(kw)
    return Config(data)


def test_jobs_run_and_survive_errors(tmp_path, capsys):
    a = App(local_cfg(tmp_path))
    assert isinstance(a.bucket, LocalBucket) and a.geo is None and a.intel_fast_until == 0.0
    calls = []

    def flaky():
        calls.append(time.monotonic())
        if len(calls) == 1:
            raise RuntimeError("first run fails")

    a.add_job("flaky", 0.05, flaky)
    a.start_jobs()
    deadline = time.monotonic() + 5
    while len(calls) < 3 and time.monotonic() < deadline:
        time.sleep(0.02)
    a._stop.set()
    assert len(calls) >= 3
    assert "job flaky" in capsys.readouterr().err


def test_sink_factory_still_works(tmp_path):
    got = []
    a = App(local_cfg(tmp_path), sink_factory=lambda bucket: lambda k, b: got.append(k))
    a.bucket.put("captures/x", b"1")
    assert got == ["captures/x"]
    assert a.bucket.get("captures/x") is None and a.bucket.list("captures/") == []


def test_config_lookup_fields(tmp_path):
    cfg = local_cfg(tmp_path)
    assert (cfg.geo_city_db, cfg.geo_asn_db, cfg.intel_enabled) == ("", "", False)
    cfg = local_cfg(tmp_path, geo_city_db="/g/c.mmdb", geo_asn_db="/g/a.mmdb", intel_enabled=True)
    assert (cfg.geo_city_db, cfg.geo_asn_db, cfg.intel_enabled) == ("/g/c.mmdb", "/g/a.mmdb", True)


def session_cookie(resp):
    cookies = " ".join(v for k, v in resp.getheaders() if k == "Set-Cookie")
    return re.search(r"__Host-sid=([^;]+)", cookies).group(1)


def test_operator_requests_tagged_and_cookie_redacted(app, operator_secret, file_validator):  # noqa: F811
    req(app, "GET", "/", headers={"Cookie": "__Host-sid=" + "A" * 43})  # a stranger
    r, _ = login_session(app, operator_secret["password"])
    sid = session_cookie(r)
    r, _ = req(app, "GET", "/console", headers={"Cookie": "theme=dark; __Host-sid=" + sid}, tls=True)
    assert r.status == 200
    got = rows(app)
    console = [x for x in got if x["route"] == "/console"][-1]
    assert console["operator"] == 1
    assert sid not in console["headers_json"]
    assert "theme=dark; __Host-sid=redacted" in console["headers_json"]
    stranger, login = got[0], [x for x in got if x["route"] == "/login" and x["method"] == "POST"][0]
    assert stranger["operator"] == 0 and "__Host-sid=redacted" in stranger["headers_json"]
    assert "__Host-pre=redacted" in login["headers_json"] and login["body_sample"] is None
    for x in got:
        assert sid not in (x["headers_json"] or "")
    files = flush_and_load(app)
    recs = [rec for d in files.values() for rec in d["Records"]]
    for d in files.values():
        file_validator.validate(d)
    tagged = [rec for rec in recs if rec["additionalEventData"]["cygne"]["route"] == "/console"]
    assert tagged and all(rec["additionalEventData"]["cygne"]["tags"]["operator"] == "1" for rec in tagged)
    home = [rec for rec in recs if rec["additionalEventData"]["cygne"]["route"] == "/"]
    assert home and "operator" not in home[0]["additionalEventData"]["cygne"]["tags"]


def test_console_csp_only_on_console(app, operator_secret):  # noqa: F811
    r, _ = req(app, "GET", "/console", tls=True)  # no session: nothing different
    assert r.status == 303 and r.getheader("Content-Security-Policy") == DEFAULT_CSP
    r, _ = login_session(app, operator_secret["password"])
    sid = session_cookie(r)
    r, _ = req(app, "GET", "/console", headers={"Cookie": "__Host-sid=" + sid}, tls=True)
    assert r.status == 200 and r.getheader("Content-Security-Policy") == CONSOLE_CSP
    r, _ = req(app, "GET", "/", headers={"Cookie": "__Host-sid=" + sid}, tls=True)
    assert r.getheader("Content-Security-Policy") == DEFAULT_CSP
    r, _ = req(app, "GET", "/console/api/summary", tls=True)
    assert r.status == 404 and r.getheader("Content-Security-Policy") == DEFAULT_CSP
    r, _ = req(app, "POST", "/console/api/summary", tls=True)
    assert r.status == 404  # no 405: strangers learn nothing about console routes


def test_public_site_routes(app):  # noqa: F811
    for path in ("/", "/pricing", "/docs", "/status", "/login"):
        r, d = req(app, "GET", path)
        assert r.status == 200 and d.startswith(b"<!doctype html>"), path
    r, d = req(app, "GET", "/static/app.css")
    assert r.status == 200 and r.getheader("Content-Type").startswith("text/css")
    assert {x["route"] for x in rows(app)} >= {"/pricing", "/status"}


@pytest.mark.parametrize("path,template,methods", [
    ("/console", "/console", ("GET",)),
    ("/console/feed", "/console/feed", ("GET",)),
    ("/console/map", "/console/map", ("GET",)),
    ("/console/ips", "/console/ips", ("GET",)),
    ("/console/canaries", "/console/canaries", ("GET",)),
    ("/console/logins", "/console/logins", ("GET",)),
    ("/console/settings", "/console/settings", ("GET",)),
    ("/console/integrations", "/console/integrations", ("GET", "POST")),
    ("/console/integrations/remove", "/console/integrations/remove", ("POST",)),
    ("/console/ip/203.0.113.7", "/console/ip/{ip}", ("GET",)),
    ("/console/ip/2001:db8::1", "/console/ip/{ip}", ("GET",)),
    ("/console/api/summary", "/console/api/summary", ("GET",)),
    ("/console/api/requests", "/console/api/requests", ("GET",)),
    ("/console/api/map", "/console/api/map", ("GET",)),
    ("/console/api/intel/status", "/console/api/intel/status", ("GET",)),
    ("/console/api/ip/::ffff:203.0.113.7", "/console/api/ip/{ip}", ("GET",)),
    ("/console/assets/console.js", "/console/assets/{file}", ("GET",)),
    ("/console/", "/console/{unmatched}", ("GET",)),
    ("/console/ip/a/b", "/console/{unmatched}", ("GET",)),
    ("/console/nothing", "/console/{unmatched}", ("GET",)),
])
def test_console_routes_table(path, template, methods):
    assert router.route_for(path) == (template, methods)


def test_console_route_param():
    assert router.route_param("/console/ip/203.0.113.7", "/console/ip/{ip}") == "203.0.113.7"
    assert router.route_param("/console/assets/x.css", "/console/assets/{file}") == "x.css"
    assert router.route_param("/console/feed", "/console/feed") == ""


def _req_row(ip, ts, **kw):
    row = {"ts": ts, "listener": "http", "src_ip": ip, "src_port": 1, "method": "GET", "path": "/",
           "route": "/", "status": 200, "headers_json": '[["Host","x"]]', "body_sample": b"\xff\x00"}
    row.update(kw)
    return row


def test_store_new_tables_and_migration(tmp_path):
    path = str(tmp_path / "old.db")
    old = sqlite3.connect(path)
    old.executescript(SCHEMA_SQL.replace(",\n    operator INTEGER NOT NULL DEFAULT 0", ""))
    old.execute("INSERT INTO requests(ts, listener, src_ip) VALUES (1, 'http', '198.51.100.9')")
    old.commit()
    old.close()
    st = Store(path)
    cols = [r["name"] for r in st.query("PRAGMA table_info(requests)")]
    assert "operator" in cols
    assert st.query("SELECT operator FROM requests") == [{"operator": 0}]
    assert {"ip_geo", "ip_intel"} <= {r["name"] for r in st.query(
        "SELECT name FROM sqlite_master WHERE type = 'table'")}
    now = 1000.0
    st.add_request(_req_row("8.8.8.8", now))
    st.add_request(_req_row("8.8.8.8", now + 1))
    st.add_request(_req_row("::ffff:1.1.1.1", now + 2))
    st.add_request(_req_row("10.0.0.1", now + 3))
    st.add_request(_req_row("9.9.9.9", now + 4, operator=1))
    st.add_request(_req_row("2001:4860:4860::8888", now + 5))
    assert st.request_count() == 7
    assert st.ips_missing_geo(10) == ["2001:4860:4860::8888", "9.9.9.9", "1.1.1.1", "8.8.8.8"]
    st.upsert_geo("8.8.8.8", {"country_code": "US", "lat": 37.7, "lon": -122.4, "asn": 15169}, now)
    assert st.ips_missing_geo(2) == ["2001:4860:4860::8888", "9.9.9.9"]
    geo = st.query("SELECT * FROM ip_geo")[0]
    assert geo["country_code"] == "US" and geo["city"] is None and geo["looked_up"] == now
    assert st.ips_for_intel(now, 0) == [("8.8.8.8", 2), ("1.1.1.1", 1), ("2001:4860:4860::8888", 1)]
    st.upsert_intel("8.8.8.8", {"score": 0, "is_tor": 0, "checked_at": now + 10})
    st.upsert_intel("1.1.1.1", {"score": 80, "checked_at": now - 100000})
    assert st.ips_for_intel(now, now) == [("1.1.1.1", 1), ("2001:4860:4860::8888", 1)]
    assert st.query("SELECT score FROM ip_intel WHERE ip = ?", ("1.1.1.1",)) == [{"score": 80}]
    # an exported row imports back under a new id with the same content
    src = st.requests_after(0, 100)[-1]
    line = json.loads(export_lines([src], "requests")[0])
    new_id = st.import_request(line)
    back = st.query("SELECT * FROM requests WHERE id = ?", (new_id,))[0]
    assert new_id != src["id"]
    assert {k: v for k, v in back.items() if k != "id"} == {k: v for k, v in src.items() if k != "id"}
    st.add_connection({"ts": now, "listener": "https", "src_ip": "8.8.8.8", "kind": "tls_error",
                       "first_bytes": b"\x16\x03"})
    conn = st.connections_after(0, 10)[0]
    cid = st.import_connection(json.loads(export_lines([conn], "connections")[0]))
    assert st.query("SELECT first_bytes FROM connections WHERE id = ?", (cid,))[0]["first_bytes"] == b"\x16\x03"
    st.close()


def test_intel_zip_is_reproducible(tmp_path):
    import importlib.util
    import os
    import zipfile
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    spec = importlib.util.spec_from_file_location("hp_build_lambda",
                                                  os.path.join(root, "scripts", "build_lambda.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    p1, sha1 = mod.build_intel_zip(str(tmp_path / "a"))
    p2, sha2 = mod.build_intel_zip(str(tmp_path / "b"))
    assert sha1 == sha2 and re.fullmatch(r"[0-9a-f]{64}", sha1)
    assert os.path.basename(p1) == f"abuseipdb-intel-{sha1}.zip"
    with zipfile.ZipFile(p1) as zf:
        assert zf.namelist() == ["abuseipdb_intel.py"]
        assert b"def handler(" in zf.read("abuseipdb_intel.py")
