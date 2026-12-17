"""Instance side of the AbuseIPDB lookups, with fake bucket and store."""

import gzip
import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from honeypot import intel  # noqa: E402
from scripts import build_lambda  # noqa: E402

KEY = "a1b2c3d4e5" * 8


class FakeBucket:
    def __init__(self):
        self.objects = {}
        self.deleted = []

    def put(self, key, body, content_type="application/gzip"):
        self.objects[key] = (body, '"%d"' % (len(body) + len(self.objects)))

    def get(self, key, etag=None, *, missing_ok=False):
        if key not in self.objects:
            return None
        body, tag = self.objects[key]
        return None if etag == tag else (body, tag)

    def list(self, prefix, start_after="", max_keys=1000):
        return sorted(k for k in self.objects if k.startswith(prefix))

    def delete(self, key):
        self.deleted.append(key)
        self.objects.pop(key, None)


class FakeStore:
    def __init__(self, rows=()):
        self.rows = list(rows)
        self.meta = {}
        self.intel = {}
        self.calls = []

    def ips_for_intel(self, since, fresh_after):
        self.calls.append((since, fresh_after))
        return self.rows

    def upsert_intel(self, ip, rec):
        self.intel[ip] = rec

    def get_meta(self, k, default=None):
        return self.meta.get(k, default)

    def set_meta(self, k, v):
        self.meta[k] = v


def test_key_trim_and_validate():
    b = FakeBucket()
    intel.save_key(b, "  " + KEY + "\n", 5.0)
    assert json.loads(b.objects[intel.CONFIG_KEY][0]) == {"key": KEY, "saved_at": 5.0}
    for bad in ("short", KEY + " extra", "x" * 41 + "!", "", "k" * 200):
        with pytest.raises(ValueError) as exc:
            intel.save_key(FakeBucket(), bad, 1.0)
        assert bad.strip() == "" or bad.strip() not in str(exc.value)


def test_save_and_remove_key_objects():
    b = FakeBucket()
    intel.save_key(b, KEY, 7.0)
    assert intel.CONFIG_KEY in b.objects
    intel.remove_key(b)
    assert b.deleted == [intel.CONFIG_KEY] and not b.objects


def test_write_pending_only_when_needed():
    b = FakeBucket()
    assert intel.write_pending(FakeStore(), b, "i-1", 1000.0) is None
    assert not b.objects
    store = FakeStore([("203.0.113.7", 9), ("198.51.100.2", 3)])
    key = intel.write_pending(store, b, "i-1", 100000.0)
    assert key == "intel/pending/i-1/100000.json"
    assert json.loads(b.objects[key][0]) == {"ips": {"203.0.113.7": 9, "198.51.100.2": 3}}
    assert store.calls == [(100000.0 - 86400, 100000.0 - 86400)]
    big = FakeStore([("10.%d.%d.1" % (i // 250, i % 250), 1) for i in range(3000)])
    k2 = intel.write_pending(big, b, "i-1", 100001.0)
    assert len(json.loads(b.objects[k2][0])["ips"]) == 2000


def test_sync_results_uses_etag():
    b = FakeBucket()
    result = {"score": 80, "total_reports": 5, "distinct_users": 3, "last_reported": "x",
              "isp": "I", "usage_type": "U", "domain": "d", "country_code": "US",
              "is_tor": 0, "is_whitelisted": 0, "checked_at": 9.0}
    b.put(intel.RESULTS_KEY, gzip.compress(json.dumps(
        {"generated_at": 1, "results": {"203.0.113.7": result}}).encode()))
    b.put(intel.STATUS_KEY, json.dumps({"state": "ok", "key_last4": "abcd", "key": "SECRET"}).encode())
    store, state = FakeStore(), {}
    assert intel.sync_results(store, b, state) == 1
    assert store.intel["203.0.113.7"]["score"] == 80
    assert intel.sync_results(store, b, state) == 0
    st = intel.status(store)
    assert st["state"] == "ok" and st["key_last4"] == "abcd"
    assert "SECRET" not in json.dumps(st) and "SECRET" not in json.dumps(store.meta)


def test_status_default():
    assert intel.status(FakeStore())["state"] == "not_configured"


def test_build_intel_zip_reproducible(tmp_path):
    p1, s1 = build_lambda.build_intel_zip(str(tmp_path / "a"))
    p2, s2 = build_lambda.build_intel_zip(str(tmp_path / "b"))
    assert s1 == s2 and open(p1, "rb").read() == open(p2, "rb").read()
    import zipfile
    with zipfile.ZipFile(p1) as zf:
        assert zf.namelist() == ["abuseipdb_intel.py"]
