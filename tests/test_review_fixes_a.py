"""Review fixes C1 and M2: missing S3 objects that answer 403, common prefix
listing, and the operator's own address kept out of lookups and login stats."""

from __future__ import annotations

import gzip
import importlib.util
import io
import json
import os
import sys
import time
import types
import urllib.parse

import pytest

from honeypot import intel, s3
from honeypot.console import queries
from honeypot.store import Store

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = "q1w2e3r4t5" * 8
NOW = 1_800_000_000.0


# -- C1: the Lambda, with S3 answering 403 for missing objects ----------------
class AccessDenied(Exception):
    response = {"Error": {"Code": "AccessDenied"},
                "ResponseMetadata": {"HTTPStatusCode": 403}}


class DeniedS3:
    """Like S3 for a role without s3:ListBucket on the key: a missing object
    answers AccessDenied, never NoSuchKey."""

    def __init__(self):
        self.objects = {}
        self.deleted = []
        self.denied = set()  # keys that exist but are not readable

    def get_object(self, Bucket, Key):
        if Key not in self.objects or Key in self.denied:
            raise AccessDenied()
        return {"Body": io.BytesIO(self.objects[Key])}

    def put_object(self, **kw):
        self.objects[kw["Key"]] = kw["Body"]

    def delete_object(self, Bucket, Key):
        self.deleted.append(Key)
        self.objects.pop(Key, None)

    def list_objects_v2(self, Bucket, Prefix, ContinuationToken=None):
        return {"Contents": [{"Key": k} for k in sorted(self.objects) if k.startswith(Prefix)]}


class Resp:
    def __init__(self, data):
        self.body = json.dumps({"data": data}).encode()

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def lam(monkeypatch):
    monkeypatch.setenv("BUCKET", "bkt")
    monkeypatch.setenv("DAILY_BUDGET", "900")
    fake = types.ModuleType("boto3")
    fake.client = lambda *a, **k: None
    monkeypatch.setitem(sys.modules, "boto3", fake)
    spec = importlib.util.spec_from_file_location(
        "abuseipdb_intel_review_a", os.path.join(ROOT, "lambdas", "abuseipdb_intel.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    store = DeniedS3()
    mod._client = store
    mod._now = lambda: NOW
    calls = []

    def opener(req, timeout=0):
        calls.append(req)
        return Resp({"abuseConfidenceScore": 80, "totalReports": 3, "countryCode": "NL"})

    mod._open = opener
    return mod, store, calls


def _status(store):
    return json.loads(store.objects["intel/status.json"])


def test_lambda_no_key_403_reports_not_configured(lam):
    mod, store, calls = lam
    assert mod.handler({}, None)["state"] == "not_configured"
    assert _status(store)["state"] == "not_configured" and not calls


def test_lambda_validate_fresh_stack_403_state(lam):
    mod, store, calls = lam
    store.objects["intel/config/abuseipdb.json"] = json.dumps(
        {"key": KEY, "saved_at": 5.0}).encode()
    event = {"Records": [{"s3": {"object": {"key": "intel/config/abuseipdb.json"}}}]}
    assert mod.handler(event, None)["state"] == "valid"
    assert len(calls) == 1
    assert _status(store)["state"] == "valid"
    assert json.loads(store.objects["intel/cache/state.json"])["checks_today"] == 1


def test_lambda_run_fresh_stack_403_everything(lam):
    mod, store, calls = lam
    store.objects["intel/config/abuseipdb.json"] = json.dumps(
        {"key": KEY, "saved_at": 5.0}).encode()
    store.objects["intel/pending/i-1/1.json"] = json.dumps({"ips": {"203.0.113.9": 3}}).encode()
    out = mod.handler({}, None)
    assert out["state"] == "ok" and out["checked"] == 1
    results = json.loads(gzip.decompress(store.objects["intel/results/current.json.gz"]))
    assert results["results"]["203.0.113.9"]["score"] == 80
    assert _status(store)["state"] == "ok"
    assert store.deleted == ["intel/pending/i-1/1.json"]


def test_lambda_key_removed_overwrites_old_status(lam):
    mod, store, _ = lam
    store.objects["intel/status.json"] = json.dumps({"state": "valid"}).encode()
    assert mod.handler({}, None)["state"] == "not_configured"
    assert _status(store)["state"] == "not_configured"


def test_lambda_403_on_pending_file_is_still_an_error(lam):
    mod, store, _ = lam
    store.objects["intel/config/abuseipdb.json"] = json.dumps({"key": KEY}).encode()
    store.objects["intel/pending/i-1/1.json"] = b"{}"
    store.denied.add("intel/pending/i-1/1.json")
    assert mod.handler({}, None)["state"] == "error"
    assert "intel/pending/i-1/1.json" not in store.deleted


def test_lambda_missing_only_for_owned_keys(lam):
    mod, _, _ = lam
    for k in (mod.CONFIG_KEY, mod.STATE_KEY, mod.STATUS_KEY, mod.RESULTS_KEY):
        assert mod._missing(AccessDenied(), k)
    assert not mod._missing(AccessDenied(), "intel/pending/i-1/1.json")
    assert not mod._missing(AccessDenied())


# -- C1: S3Bucket.get(missing_ok) and list_prefixes -----------------------------
class StaticCreds:
    def get(self):
        return s3.Credentials("AKIDEXAMPLE", "not-a-real-secret", "TOKEN")


def _bucket(replies):
    """S3Bucket whose transport returns canned (status, headers, body) replies
    and records each request's method, path and query."""
    b = s3.S3Bucket("b-1", "eu-north-1", StaticCreds())
    seen = []

    def call(method, path, query, body, headers):
        seen.append((method, path, dict(urllib.parse.parse_qsl(query)),
                     headers.get("authorization", "")))
        return replies.pop(0)

    b._call = call
    return b, seen


def test_s3bucket_get_missing_ok():
    b, seen = _bucket([(403, {}, b"<Error>AccessDenied</Error>")] * 2
                      + [(404, {}, b""), (200, {"etag": '"e1"'}, b"body")])
    with pytest.raises(OSError):
        b.get("intel/status.json")
    assert b.get("intel/status.json", missing_ok=True) is None
    assert b.get("intel/status.json", None, missing_ok=True) is None  # 404
    assert b.get("intel/status.json", '"e0"', missing_ok=True) == (b"body", '"e1"')
    assert all(s[3].startswith("AWS4-HMAC-SHA256 ") for s in seen)


def _prefix_page(prefixes, token=""):
    ns = "http://s3.amazonaws.com/doc/2006-03-01/"
    body = "".join("<CommonPrefixes><Prefix>%s</Prefix></CommonPrefixes>" % p for p in prefixes)
    tok = "<NextContinuationToken>%s</NextContinuationToken>" % token if token else ""
    return ('<?xml version="1.0" encoding="UTF-8"?><ListBucketResult xmlns="%s">'
            "<IsTruncated>%s</IsTruncated>%s%s</ListBucketResult>"
            % (ns, "true" if token else "false", tok, body)).encode()


def test_s3bucket_list_prefixes_follows_tokens():
    b, seen = _bucket([(200, {}, _prefix_page(["captures/i-0abc/"], "tok/2")),
                       (200, {}, _prefix_page(["captures/i-0def/"]))])
    assert b.list_prefixes("captures/") == ["captures/i-0abc/", "captures/i-0def/"]
    assert seen[0][1] == "/"
    assert seen[0][2] == {"list-type": "2", "prefix": "captures/", "delimiter": "/"}
    assert seen[1][2]["continuation-token"] == "tok/2"


def test_s3bucket_list_prefixes_page_cap_and_error():
    b, seen = _bucket([(200, {}, _prefix_page(["p%d/" % i], "t%d" % i))
                       for i in range(s3.LIST_MAX_PAGES + 5)])
    assert len(b.list_prefixes("captures/")) == s3.LIST_MAX_PAGES
    assert len(seen) == s3.LIST_MAX_PAGES
    b, _ = _bucket([(403, {}, b"denied")])
    with pytest.raises(OSError):
        b.list_prefixes("captures/")


class MissingOkBucket:
    def __init__(self):
        self.asked = []

    def get(self, key, etag=None, *, missing_ok=False):
        self.asked.append((key, missing_ok))
        if not missing_ok:
            raise OSError("S3 GET 403")
        return None


class PlainBucket:
    """A bucket without the keyword (like the local test bucket)."""

    def __init__(self):
        self.asked = []

    def get(self, key, etag=None):
        self.asked.append(key)
        return None


class MetaStore:
    def __init__(self):
        self.meta = {}

    def set_meta(self, k, v):
        self.meta[k] = v

    def upsert_intel(self, ip, rec):
        raise AssertionError("nothing to upsert")


def test_sync_results_passes_missing_ok():
    b = MissingOkBucket()
    assert intel.sync_results(MetaStore(), b, {}) == 0
    assert b.asked == [(intel.STATUS_KEY, True), (intel.RESULTS_KEY, True)]
    plain = PlainBucket()
    assert intel.sync_results(MetaStore(), plain, {}) == 0
    assert plain.asked == [intel.STATUS_KEY, intel.RESULTS_KEY]


# -- M2: the operator's own address ---------------------------------------------
# Globally routable (documentation ranges are not, and would be skipped anyway).
OPERATOR = "1.0.0.20"
ATTACKER = "9.9.9.50"
OTHER = "4.2.2.77"


@pytest.fixture
def store():
    s = Store(":memory:")
    yield s
    s.close()


def _add(store, ip, ts, operator=0, **kw):
    row = {"ts": ts, "listener": "https", "src_ip": ip, "src_port": 40000, "method": "GET",
           "path": "/", "route": "/", "status": 200, "operator": operator}
    row.update(kw)
    return store.add_request(row)


def _login(store, ip, ts, status=303, user="someone", operator=0):
    return _add(store, ip, ts, operator, method="POST", path="/login", route="/login", status=status,
                attempted_user=user)


def test_ips_for_intel_excludes_operator_address(store):
    t = time.time()
    _login(store, OPERATOR, t - 30)                 # sign-in: before the session
    _add(store, OPERATOR, t - 20, operator=1)        # console use
    _add(store, ATTACKER, t - 10)
    _add(store, ATTACKER, t - 5)
    assert store.ips_for_intel(since=t - 3600, fresh_after=t - 86400) == [(ATTACKER, 2)]


def test_ips_for_intel_excludes_mapped_spelling_and_session_ip(store):
    t = time.time()
    _add(store, "::ffff:" + OPERATOR, t - 20, operator=1)
    _login(store, OPERATOR, t - 30)
    _login(store, "192.0.2.200", t - 25)  # not public: never sent anyway
    _login(store, OTHER, t - 15)
    store._exec("INSERT INTO sessions(token_hash, src_ip, created, last_seen) VALUES (?,?,?,?)",
                ("h", OTHER, t, t))
    _add(store, ATTACKER, t - 10)
    assert store.ips_for_intel(since=t - 3600, fresh_after=t - 86400) == [(ATTACKER, 1)]


def test_login_stats_exclude_operator_address(store):
    t = time.time()
    _login(store, OPERATOR, t - 300)                       # operator sign-in, operator = 0
    _login(store, OPERATOR, t - 200, operator=1)           # with a session
    _add(store, OPERATOR, t - 100, operator=1)
    _login(store, ATTACKER, t - 90, status=401, user="admin")
    _login(store, ATTACKER, t - 80, status=429, user="root")
    s = queries.summary(store, t - 3600, t + 1)
    assert s["login_attempts"] == 2
    assert s["logins_locked"] == 1
    assert sum(s["series"]["login_attempts"]) == 2
    assert sum(s["series"]["logins_locked"]) == 1


def test_login_stats_exclude_session_ip(store):
    t = time.time()
    _login(store, OPERATOR, t - 60)
    store._exec("INSERT INTO sessions(token_hash, src_ip, created, last_seen) VALUES (?,?,?,?)",
                ("h", OPERATOR, t, t))
    _login(store, ATTACKER, t - 50, status=401)
    assert queries.summary(store, t - 3600, t + 1)["login_attempts"] == 1
