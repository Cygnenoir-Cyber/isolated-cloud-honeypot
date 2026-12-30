"""Public decoy site: pages render, no brand leaks, canary prefix, login rules."""

from __future__ import annotations

import http.client
import re

import pytest

from honeypot import pages, site_pages
from honeypot.auth import OperatorAuth
from honeypot.config import Config
from honeypot.persona import PROVIDER_RE, Persona
from honeypot.server import App
from honeypot.store import Store

SITE = "Acme Data Exchange"
FORBIDDEN = re.compile(r"honeypot|cygne|/console/assets/", re.IGNORECASE)
PUBLIC = ["/", "/pricing", "/docs", "/status", "/login", "/assets/site.css", "/robots.txt",
          "/sitemap.xml", "/llms.txt", "/openapi.json", "/.env", "/.git/config", "/config.json",
          "/api/v1/status", "/api/v1/users", "/api/v1/keys", "/graphql", "/admin",
          "/.well-known/security.txt", "/nothing-here"]


@pytest.fixture
def app(tmp_path, tls_files, operator_secret):
    cert, key = tls_files
    cfg = Config({
        "site_name": SITE, "target": "test-target", "env": "test",
        "account_id": "123456789012", "region": "eu-north-1", "instance_id": "i-test",
        "bind": "127.0.0.1", "http_port": 0, "https_port": 0, "tls_cert": cert, "tls_key": key,
        "db_path": str(tmp_path / "captures.db"), "credential_path": "",
        "persona_seed": "c4n4ryC4n4ry", "log_destination": "both", "regional_bucket": "regional",
        "central_account_id": "111111111111", "central_region": "us-east-1",
        "sink": "local", "local_dir": str(tmp_path / "out"),
    })
    store = Store(cfg.db_path)
    op = OperatorAuth(store, operator_secret["username"], operator_secret["hash"])
    a = App(cfg, auth=op, store=store)
    a.start()
    a.http_port = a.listeners[0].server_address[1]
    yield a
    for lst in a.listeners:
        lst.shutdown()
        lst.server_close()


def fetch(app, path):
    c = http.client.HTTPConnection("127.0.0.1", app.http_port, timeout=15)
    c.request("GET", path)
    r = c.getresponse()
    data = r.read()
    heads = "".join(f"{k}:{v}" for k, v in r.getheaders()).encode()
    c.close()
    return r.status, data, heads


def test_pages_render_in_isolation():
    csrf = "x" * 43
    for seed in ("seedaaaa", "seedbbbb", "seedcccc"):
        p = Persona(seed, SITE)
        for b in (site_pages.landing(p), site_pages.pricing(p), site_pages.docs(p), site_pages.status(p),
                  site_pages.login(p, csrf, True, "note")):
            text = b.decode("utf-8")
            assert text.lower().startswith("<!doctype html>")
            assert p.css_path in text and SITE in text
            assert "<script" not in text.lower()
            assert " style=" not in text
            assert not FORBIDDEN.search(text)
        assert not FORBIDDEN.search(site_pages.css(p).decode())


def test_site_name_is_escaped():
    out = site_pages.landing(Persona("seedaaaa", "<b>x</b>")).decode()
    assert "<b>x</b>" not in out and "&lt;b&gt;" in out


def test_public_pages_render(app):
    for path in ("/", "/pricing", "/docs", "/status", "/login"):
        status, data, _ = fetch(app, path)
        assert status == 200, path
        assert app.persona.css_path.encode() in data, path


def test_no_brand_leak_in_public_responses(app):
    for path in PUBLIC:
        _, data, heads = fetch(app, path)
        assert not FORBIDDEN.search((data + heads).decode("utf-8", "replace")), path


def test_planted_secrets_look_like_nobodys_format():
    p = Persona("seedaaaa")
    for v in p.secrets.values():
        assert not PROVIDER_RE.search(v) and "CANARY" not in v
    assert p.secrets["GIT"] in pages.git_config(p).decode()


def test_login_rules_kept():
    p = Persona("seedaaaa", SITE)
    out = site_pages.login(p, "tok").decode()
    assert str(p.password_hint[0]) in out and str(p.password_hint[1]) in out
    pw = re.search(r"<input[^>]*type=\"password\"[^>]*>", out).group(0)
    assert "maxlength" not in pw
    assert 'name="csrf" value="tok"' in out
    assert 'name="username"' in out and 'name="password"' in out
