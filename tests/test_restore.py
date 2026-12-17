from __future__ import annotations

import datetime as dt
import gzip
import time

import pytest

from honeypot.restore import restore_history
from honeypot.store import Store, export_lines

DAY = 86400
NOW = dt.datetime(2026, 12, 17, 12, 0, tzinfo=dt.timezone.utc).timestamp()


class FakeBucket:
    def __init__(self):
        self.objs = {}

    def put(self, key, body, content_type="application/gzip"):
        self.objs[key] = body

    def get(self, key, etag=None):
        return (self.objs[key], "e") if key in self.objs else None

    def list(self, prefix, start_after="", max_keys=1000):
        return sorted(k for k in self.objs if k.startswith(prefix))


class FakeStore:
    def __init__(self):
        self.meta = {}
        self.requests = []
        self.connections = []

    def get_meta(self, k, default=None):
        return self.meta.get(k, default)

    def set_meta(self, k, v):
        self.meta[k] = v

    def import_request(self, row):
        self.requests.append(row)
        return len(self.requests)

    def import_connection(self, row):
        self.connections.append(row)
        return len(self.connections)


def req(ts, path="/x", **kw):
    r = {"id": 1, "ts": ts, "listener": "http", "src_ip": "203.0.113.7", "path": path,
         "headers": {"Host": "a"}, "body_sample": b"\x00\xffabc".decode("latin-1")}
    r.update(kw)
    return r


def put_file(bucket, kind, ts, rows, name="a1b2c3d4"):
    t = dt.datetime.fromtimestamp(ts, dt.timezone.utc)
    key = f"captures/i-1/{t:%Y/%m/%d}/{kind}_{t:%Y%m%dT%H%M%S}Z_{name}.jsonl.gz"
    import json
    body = "\n".join(json.dumps(dict(r, record_kind=kind)) for r in rows) + "\n"
    bucket.put(key, gzip.compress(body.encode()))
    return key


def test_restore_twice_imports_nothing_and_exports_nothing():
    b, s = FakeBucket(), FakeStore()
    put_file(b, "requests", NOW - 3600, [req(NOW - 3600), req(NOW - 3000)])
    put_file(b, "connections", NOW - 3600, [{"ts": NOW - 3600, "listener": "tcp", "src_ip": "1.2.3.4",
                                              "kind": "scan"}])
    assert restore_history(s, b, 30 * DAY, 1000, NOW) == 3
    assert s.meta["exported_requests"] == "2"
    assert s.meta["exported_connections"] == "1"
    assert restore_history(s, b, 30 * DAY, 1000, NOW) == 0
    assert len(s.requests) == 2 and len(s.connections) == 1
    assert s.meta["exported_requests"] == "2"
    assert any(k.startswith("restored:captures/") for k in s.meta)
    # bytes and headers come back in store form
    assert s.requests[0]["body_sample"] == b"\x00\xffabc"
    assert "id" not in s.requests[0] and "record_kind" not in s.requests[0]
    assert '"Host"' in s.requests[0]["headers_json"]


def test_restore_respects_age_and_rows():
    b, s = FakeBucket(), FakeStore()
    put_file(b, "requests", NOW - 60 * DAY, [req(NOW - 60 * DAY, "/old")], "00000001")
    put_file(b, "requests", NOW - 2 * DAY, [req(NOW - 2 * DAY, "/a"), req(NOW - 2 * DAY + 1, "/b")], "00000002")
    put_file(b, "requests", NOW - 1 * DAY, [req(NOW - DAY, "/c"), req(NOW - DAY + 1, "/d")], "00000003")
    assert restore_history(s, b, 30 * DAY, 3, NOW) == 3
    assert [r["path"] for r in s.requests] == ["/b", "/c", "/d"]
    assert "/old" not in [r["path"] for r in s.requests]


def test_restore_ignores_bad_files_and_no_bucket():
    b, s = FakeBucket(), FakeStore()
    b.objs["captures/i-1/2026/12/16/requests_20261216T000000Z_aaaa.jsonl.gz"] = b"not gzip"
    b.objs["captures/i-1/readme.txt"] = b"x"
    assert restore_history(s, b, 30 * DAY, 10, NOW) == 0
    assert restore_history(s, None, 30 * DAY, 10, NOW) == 0


def test_export_then_restore_roundtrip(tmp_path):
    src = Store(str(tmp_path / "a.db"))
    if not hasattr(Store, "import_request"):
        pytest.skip("needs Store.import_request from the foundation task (after merge)")
    now = time.time()
    src.add_request({"ts": now - 10, "listener": "https", "src_ip": "198.51.100.9", "method": "POST",
                     "path": "/p", "headers_json": '{"A":"b"}', "body_sample": b"\x00\x01\xfe",
                     "status": 200})
    src.add_connection({"ts": now - 9, "listener": "tcp", "src_ip": "198.51.100.9", "kind": "raw",
                        "first_bytes": b"\xff\x00GET"})
    b = FakeBucket()
    put_file_rows = {"requests": src.requests_after(0), "connections": src.connections_after(0)}
    for kind, rows in put_file_rows.items():
        t = dt.datetime.fromtimestamp(now, dt.timezone.utc)
        key = f"captures/i-1/{t:%Y/%m/%d}/{kind}_{t:%Y%m%dT%H%M%S}Z_abcd1234.jsonl.gz"
        b.put(key, gzip.compress(("\n".join(export_lines(rows, kind)) + "\n").encode()))
    dst = Store(str(tmp_path / "b.db"))
    assert restore_history(dst, b, 30 * DAY, 1000, now) == 2
    r = dst.requests_after(0)[0]
    o = src.requests_after(0)[0]
    for k in ("ts", "src_ip", "method", "path", "body_sample", "status"):
        assert r[k] == o[k]
    assert dst.connections_after(0)[0]["first_bytes"] == b"\xff\x00GET"
    assert dst.get_meta("exported_requests") == str(r["id"])
    assert restore_history(dst, b, 30 * DAY, 1000, now) == 0
