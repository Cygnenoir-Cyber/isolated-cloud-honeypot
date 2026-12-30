"""The AbuseIPDB lookup Lambda with a fake boto3 client and a fake opener."""

import gzip
import importlib.util
import io
import json
import logging
import os
import sys
import types
import urllib.error
from typing import ClassVar

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
KEY = "z9y8x7w6v5" * 8
NOW = 1_800_000_000.0


class NoSuchKey(Exception):
    response: ClassVar = {"Error": {"Code": "NoSuchKey"}}


class FakeS3:
    def __init__(self):
        self.objects = {}
        self.deleted = []

    def get_object(self, Bucket, Key):
        if Key not in self.objects:
            raise NoSuchKey()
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


def api_data(score=50):
    return {"abuseConfidenceScore": score, "totalReports": 4, "numDistinctUsers": 2,
            "lastReportedAt": "2026-01-01T00:00:00+00:00", "isp": "Example ISP",
            "usageType": "Data Center", "domain": "example.net", "countryCode": "NL",
            "isTor": False, "isWhitelisted": False}


@pytest.fixture
def lam(monkeypatch):
    monkeypatch.setenv("BUCKET", "bkt")
    monkeypatch.setenv("DAILY_BUDGET", "900")
    fake = types.ModuleType("boto3")
    fake.client = lambda *a, **k: None
    monkeypatch.setitem(sys.modules, "boto3", fake)
    spec = importlib.util.spec_from_file_location(
        "abuseipdb_intel_t", os.path.join(ROOT, "lambdas", "abuseipdb_intel.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    s3 = FakeS3()
    mod._client = s3
    mod._now = lambda: NOW
    calls = []

    def opener(req, timeout=0):
        calls.append(req)
        return Resp(api_data())

    mod._open = opener
    return mod, s3, calls


def set_key(s3):
    s3.objects["intel/config/abuseipdb.json"] = json.dumps({"key": KEY, "saved_at": 123.0}).encode()


def add_pending(s3, name, ips):
    s3.objects[f"intel/pending/i-1/{name}.json"] = json.dumps({"ips": ips}).encode()


def status(s3):
    return json.loads(s3.objects["intel/status.json"])


def results(s3):
    return json.loads(gzip.decompress(s3.objects["intel/results/current.json.gz"]))["results"]


def test_lambda_not_configured(lam):
    mod, s3, calls = lam
    assert mod.handler({}, None)["state"] == "not_configured"
    assert status(s3)["state"] == "not_configured" and not calls


def test_lambda_budget_and_skip(lam):
    mod, s3, calls = lam
    mod.os.environ["DAILY_BUDGET"] = "2"
    set_key(s3)
    add_pending(s3, "1", {"203.0.113.1": 1, "203.0.113.2": 9, "203.0.113.3": 5})
    s3.objects["intel/cache/state.json"] = json.dumps({
        "day": "2027-01-15", "checks_today": 0, "backoff_until": 0,
        "results": {"203.0.113.3": {"checked_at": NOW - 3600, "score": 1}},
    }).encode()
    mod.handler({}, None)
    asked = [c.full_url.split("ipAddress=")[1].split("&")[0] for c in calls]
    assert asked == ["203.0.113.2", "203.0.113.1"]  # busiest first, .3 skipped (fresh), budget 2
    assert calls[0].get_header("Key") == KEY and calls[0].get_header("Accept") == "application/json"
    assert "maxAgeInDays=90" in calls[0].full_url
    st = status(s3)
    assert st["state"] == "ok" and st["checks_today"] == 2 and st["key_last4"] == KEY[-4:]
    assert KEY not in json.dumps(st)
    assert s3.deleted == ["intel/pending/i-1/1.json"]
    assert set(results(s3)) == {"203.0.113.1", "203.0.113.2", "203.0.113.3"}
    add_pending(s3, "2", {"203.0.113.9": 1})
    mod.handler({}, None)
    assert len(calls) == 2  # budget exhausted for the day


def test_lambda_401_marks_rejected(lam):
    mod, s3, calls = lam
    set_key(s3)
    add_pending(s3, "1", {"203.0.113.1": 2, "203.0.113.2": 1})

    def opener(req, timeout=0):
        calls.append(req)
        raise urllib.error.HTTPError(req.full_url, 401, "no", {}, None)

    mod._open = opener
    mod.handler({}, None)
    assert len(calls) == 1
    assert status(s3)["state"] == "key_rejected"


def test_lambda_429_backoff(lam):
    mod, s3, calls = lam
    set_key(s3)
    add_pending(s3, "1", {"203.0.113.1": 2})

    def opener(req, timeout=0):
        calls.append(req)
        raise urllib.error.HTTPError(req.full_url, 429, "slow", {"Retry-After": "600"}, None)

    mod._open = opener
    mod.handler({}, None)
    st = json.loads(s3.objects["intel/cache/state.json"])
    assert st["backoff_until"] == NOW + 600
    assert status(s3)["state"] == "rate_limited"
    add_pending(s3, "2", {"203.0.113.5": 2})
    n = len(calls)
    mod.handler({}, None)
    assert len(calls) == n  # still backing off


def test_lambda_s3_event_validates_key(lam):
    mod, s3, calls = lam
    set_key(s3)
    event = {"Records": [{"s3": {"object": {"key": "intel/config/abuseipdb.json"}}}]}
    assert mod.handler(event, None)["state"] == "valid"
    assert status(s3)["state"] == "valid" and status(s3)["key_saved_at"] == 123.0
    assert "ipAddress=8.8.8.8" in calls[0].full_url

    def opener(req, timeout=0):
        raise urllib.error.HTTPError(req.full_url, 403, "no", {}, None)

    mod._open = opener
    mod.handler(event, None)
    assert status(s3)["state"] == "key_rejected"


def test_lambda_prunes_results_older_than_7_days(lam):
    mod, s3, _calls = lam
    set_key(s3)
    old = {"checked_at": NOW - 8 * 86400, "score": 9}
    new = {"checked_at": NOW - 2 * 86400, "score": 9}
    s3.objects["intel/cache/state.json"] = json.dumps({
        "day": "2027-01-15", "checks_today": 0, "backoff_until": 0,
        "results": {"198.51.100.1": old, "198.51.100.2": new}}).encode()
    mod.handler({}, None)
    assert set(results(s3)) == {"198.51.100.2"}


def test_lambda_never_logs_key(lam, caplog, capsys):
    mod, s3, _calls = lam
    set_key(s3)
    add_pending(s3, "1", {"203.0.113.1": 2})

    def opener(req, timeout=0):
        raise urllib.error.URLError("boom " + req.get_header("Key"))

    mod._open = opener
    with caplog.at_level(logging.DEBUG):
        mod.handler({}, None)
        mod.handler({"Records": [{"s3": {"object": {"key": "intel/config/abuseipdb.json"}}}]}, None)
    out = capsys.readouterr()
    assert KEY not in caplog.text and KEY not in out.out + out.err
    assert KEY not in json.dumps(status(s3))
