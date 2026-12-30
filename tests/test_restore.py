from __future__ import annotations

import datetime as dt
import gzip
import json
import os
import pathlib
import threading
import time

from honeypot import restore
from honeypot.config import Config
from honeypot.restore import restore_history
from honeypot.server import App, LocalBucket
from honeypot.store import Store, export_lines

DAY = 86400
NOW = dt.datetime(2026, 12, 17, 12, 0, tzinfo=dt.timezone.utc).timestamp()


class FakeBucket:
    def __init__(self):
        self.objs = {}
        self.lists = []
        self.gets = []

    def put(self, key, body, content_type="application/gzip"):
        self.objs[key] = body

    def get(self, key, etag=None):
        self.gets.append(key)
        return (self.objs[key], "e") if key in self.objs else None

    def list(self, prefix, start_after="", max_keys=1000):
        self.lists.append((prefix, start_after))
        return sorted(k for k in self.objs if k.startswith(prefix) and k > start_after)[:max_keys * 20]

    def list_prefixes(self, prefix):
        out = set()
        for k in self.objs:
            if k.startswith(prefix) and "/" in k[len(prefix):]:
                out.add(prefix + k[len(prefix):].split("/", 1)[0] + "/")
        return sorted(out)


def req(ts, path="/x", **kw):
    r = {"id": 1, "ts": ts, "listener": "http", "src_ip": "203.0.113.7", "path": path,
         "headers": {"Host": "a"}, "body_sample": b"\x00\xffabc".decode("latin-1")}
    r.update(kw)
    return r


def conn(ts, **kw):
    r = {"id": 1, "ts": ts, "listener": "tcp", "src_ip": "1.2.3.4", "kind": "scan"}
    r.update(kw)
    return r


def put_file(bucket, kind, ts, rows, name="a1b2c3d4", iid="i-1"):
    t = dt.datetime.fromtimestamp(ts, dt.timezone.utc)
    key = f"captures/{iid}/{t:%Y/%m/%d}/{kind}_{t:%Y%m%dT%H%M%S}Z_{name}.jsonl.gz"
    body = "\n".join(json.dumps(dict(r, record_kind=kind)) for r in rows) + "\n"
    bucket.put(key, gzip.compress(body.encode()))
    return key


def paths(store):
    return [r["path"] for r in store.query("SELECT path FROM requests ORDER BY id")]


def make_app(tmp_path, bucket=None, store=None):
    cfg = Config({
        "target": "honeypot-test", "env": "test",
        "account_id": "000000000000", "region": "eu-north-1", "instance_id": "i-live",
        "bind": "127.0.0.1", "http_port": 0, "https_port": 0,
        "db_path": str(tmp_path / "captures.db"), "credential_path": "",
        "persona_seed": "c4n4ryC4n4ry", "log_destination": "regional", "regional_bucket": "regional",
        "sink": "local", "local_dir": str(tmp_path / "out"),
    })
    factory = (lambda name: bucket) if bucket is not None else None
    return App(cfg, bucket_factory=factory, store=store or Store(cfg.db_path))


def exported_rows(bucket, keys):
    out = []
    for k in keys:
        got = bucket.get(k)
        out.extend(json.loads(line) for line in gzip.decompress(got[0]).decode().splitlines() if line)
    return out


def test_newest_first_across_instances_and_id_order_is_time_order(tmp_path):
    b, s = FakeBucket(), Store(str(tmp_path / "a.db"))
    put_file(b, "requests", NOW - 3 * DAY, [req(NOW - 3 * DAY, "/old")], "00000001", iid="i-aaa")
    put_file(b, "requests", NOW - 1 * DAY, [req(NOW - DAY, "/c"), req(NOW - DAY + 1, "/d")],
             "00000003", iid="i-zzz")
    put_file(b, "requests", NOW - 2 * DAY, [req(NOW - 2 * DAY, "/a"), req(NOW - 2 * DAY + 1, "/b")],
             "00000002", iid="i-aaa")
    assert restore_history(s, b, 7 * DAY, 3, NOW) == 3
    # The newest three rows, whatever instance sorts first; ids follow time.
    assert paths(s) == ["/b", "/c", "/d"]
    # max_rows reached: the oldest file was never read.
    assert not any("00000001" in k for k in b.gets)


def test_listing_is_per_instance_and_windowed():
    b, s = FakeBucket(), Store(":memory:")
    put_file(b, "requests", NOW - 30 * DAY, [req(NOW - 30 * DAY, "/old")], "00000001", iid="i-1")
    put_file(b, "requests", NOW - DAY, [req(NOW - DAY, "/new")], "00000002", iid="i-2")
    assert restore_history(s, b, 7 * DAY, 1000, NOW) == 1
    assert sorted(b.lists) == [("captures/i-1/", "captures/i-1/2026/12/10"),
                               ("captures/i-2/", "captures/i-2/2026/12/10")]
    assert not any("00000001" in k for k in b.gets)
    assert paths(s) == ["/new"]


def test_listing_at_the_page_cap_warns_and_lists_on(capsys, monkeypatch):
    monkeypatch.setattr(restore, "LIST_CAP", 2)
    b, s = FakeBucket(), Store(":memory:")
    for i in range(3):
        put_file(b, "requests", NOW - 3600 + i, [req(NOW - 3600 + i, f"/{i}")], f"0000000{i}")
    real = b.list
    b.list = lambda prefix, start_after="", max_keys=1000: real(prefix, start_after, max_keys)[:2]
    assert restore_history(s, b, 7 * DAY, 1000, NOW) == 3
    assert "page cap" in capsys.readouterr().err


def test_crash_mid_file_leaves_no_rows_and_no_mark(tmp_path):
    b, s = FakeBucket(), Store(str(tmp_path / "a.db"))
    bad = put_file(b, "requests", NOW - 3600, [req(NOW - 3600, "/a"), req(NOW - 3599, "/b")], "0000000b")
    good = put_file(b, "requests", NOW - 7200, [req(NOW - 7200, "/g")], "0000000a")
    real = s.import_file

    def failing(key, requests_rows, connection_rows, reserve=100000):
        if key == bad:  # a row that breaks NOT NULL after the first rows went in
            requests_rows = [*requests_rows, {"ts": NOW - 3598, "listener": None, "src_ip": "x"}]
        return real(key, requests_rows, connection_rows, reserve)

    s.import_file = failing
    assert restore_history(s, b, 7 * DAY, 1000, NOW) == 1
    assert paths(s) == ["/g"]
    assert s.get_meta("restored:" + bad) is None
    assert s.get_meta("restored:" + good) == "1"
    s.import_file = real  # the next run retries the unmarked file only
    assert restore_history(s, b, 7 * DAY, 1000, NOW) == 2
    assert sorted(paths(s)) == ["/a", "/b", "/g"]


def test_restore_twice_imports_nothing_and_exports_nothing(tmp_path):
    b = FakeBucket()
    put_file(b, "requests", NOW - 3600, [req(NOW - 3600), req(NOW - 3000)])
    put_file(b, "connections", NOW - 3600, [conn(NOW - 3600)])
    a = make_app(tmp_path, b)
    s = a.store
    assert restore_history(s, b, 7 * DAY, 1000, NOW) == 3
    assert restore_history(s, b, 7 * DAY, 1000, NOW) == 0
    assert s.request_count() == 2
    assert len(s.connections_after(-1)) == 1
    assert any(k.startswith("restored:captures/") for k in (
        r["k"] for r in s.query("SELECT k FROM meta")))
    assert a.export_captures() == []
    # bytes and headers come back in store form
    r = s.requests_after(0)[0]
    assert r["body_sample"] == b"\x00\xffabc"
    assert '"Host"' in r["headers_json"]
    # a live row after the restore is exported, alone
    s.add_request({"ts": NOW, "listener": "http", "src_ip": "198.51.100.1", "path": "/live"})
    keys = a.export_captures()
    assert [x["path"] for x in exported_rows(b, keys)] == ["/live"]
    assert a.export_captures() == []


def test_background_restore_after_listeners_is_never_reexported(tmp_path):
    now = time.time()
    local = LocalBucket(str(tmp_path / "out" / "regional"))
    put_file(local, "requests", now - 3600, [req(now - 3600, "/r1"), req(now - 3500, "/r2")], iid="i-old")
    put_file(local, "connections", now - 3600, [conn(now - 3600)], iid="i-old")
    gate = threading.Event()
    real_get = local.get

    def slow_get(key, etag=None):
        gate.wait(10)
        return real_get(key, etag)

    local.get = slow_get
    a = make_app(tmp_path, local)
    a.start()
    try:
        assert a.listeners and a.restore_thread is not None
        # Listeners are up and recording while the restore waits on S3.
        a.store.add_request({"ts": now, "listener": "http", "src_ip": "198.51.100.1", "path": "/live1"})
        a.store.add_connection({"ts": now, "listener": "tcp", "src_ip": "198.51.100.1", "kind": "raw"})
        gate.set()
        a.restore_thread.join(10)
        assert not a.restore_thread.is_alive()
        a.store.add_request({"ts": now + 1, "listener": "http", "src_ip": "198.51.100.1", "path": "/live2"})
        keys = a.export_captures()
        got = exported_rows(local, keys)
        assert sorted(x.get("path") or x["kind"] for x in got) == ["/live1", "/live2", "raw"]
        assert sorted(paths(a.store)) == ["/live1", "/live2", "/r1", "/r2"]
        assert a.export_captures() == []
    finally:
        a._stop.set()
        for lst in a.listeners:
            lst.shutdown()
            lst.server_close()


def test_no_restore_when_store_has_requests(tmp_path):
    b = FakeBucket()
    put_file(b, "requests", time.time() - 60, [req(time.time() - 60, "/r")])
    a = make_app(tmp_path, b)
    a.store.add_request({"ts": time.time(), "listener": "http", "src_ip": "198.51.100.1", "path": "/x"})
    a.start()
    try:
        assert a.restore_thread is None and b.lists == []
    finally:
        a._stop.set()
        for lst in a.listeners:
            lst.shutdown()
            lst.server_close()


def test_max_rows_stops_early_per_table():
    b, s = FakeBucket(), Store(":memory:")
    for i in range(5):
        put_file(b, "requests", NOW - DAY + i, [req(NOW - DAY + i, f"/{i}a"), req(NOW - DAY + i, f"/{i}b")],
                 f"0000000{i}")
    put_file(b, "connections", NOW - 2 * DAY, [conn(NOW - 2 * DAY)])
    assert restore_history(s, b, 7 * DAY, 3, NOW) == 4
    assert s.request_count() == 3 and len(s.connections_after(-1)) == 1
    req_gets = [k for k in b.gets if "/requests_" in k]
    assert len(req_gets) == 2  # files 4 and 3; 0 to 2 never read
    assert restore_history(s, b, 7 * DAY, 0, NOW) == 0


def test_restore_ignores_bad_files_and_no_bucket():
    b, s = FakeBucket(), Store(":memory:")
    b.objs["captures/i-1/2026/12/16/requests_20261216T000000Z_aaaa.jsonl.gz"] = b"not gzip"
    b.objs["captures/i-1/readme.txt"] = b"x"
    assert restore_history(s, b, 7 * DAY, 10, NOW) == 0
    assert restore_history(s, None, 7 * DAY, 10, NOW) == 0


def test_local_bucket_list_prefixes(tmp_path):
    lb = LocalBucket(str(tmp_path / "b"))
    lb.put("captures/i-2/2026/12/17/x.jsonl.gz", b"1")
    lb.put("captures/i-1/2026/12/17/y.jsonl.gz", b"1")
    lb.put("intel/pending/i-1.json", b"1")
    assert lb.list_prefixes("captures/") == ["captures/i-1/", "captures/i-2/"]
    assert lb.list_prefixes("") == ["captures/", "intel/"]
    assert lb.list_prefixes("nothing/") == []


def test_export_then_restore_roundtrip(tmp_path):
    src = Store(str(tmp_path / "a.db"))
    now = time.time()
    src.add_request({"ts": now - 10, "listener": "https", "src_ip": "198.51.100.9", "method": "POST",
                     "path": "/p", "headers_json": '{"A":"b"}', "body_sample": b"\x00\x01\xfe",
                     "status": 200})
    src.add_connection({"ts": now - 9, "listener": "tcp", "src_ip": "198.51.100.9", "kind": "raw",
                        "first_bytes": b"\xff\x00GET"})
    b = FakeBucket()
    for kind, rows in {"requests": src.requests_after(0), "connections": src.connections_after(0)}.items():
        t = dt.datetime.fromtimestamp(now, dt.timezone.utc)
        key = f"captures/i-1/{t:%Y/%m/%d}/{kind}_{t:%Y%m%dT%H%M%S}Z_abcd1234.jsonl.gz"
        b.put(key, gzip.compress(("\n".join(export_lines(rows, kind)) + "\n").encode()))
    dst = Store(str(tmp_path / "b.db"))
    assert restore_history(dst, b, 7 * DAY, 1000, now) == 2
    r = dst.requests_after(0)[0]
    o = src.requests_after(0)[0]
    for k in ("ts", "src_ip", "method", "path", "body_sample", "status"):
        assert r[k] == o[k]
    assert dst.connections_after(0)[0]["first_bytes"] == b"\xff\x00GET"
    assert restore.restored_id_ranges(dst, "requests") == [(0, 1000)]
    assert r["id"] == 1000
    assert dst.add_request({"ts": now, "listener": "http", "src_ip": "x"}) == 1001
    assert restore_history(dst, b, 7 * DAY, 1000, now) == 0


def test_old_files_are_masked_as_they_are_read(tmp_path):
    b, s = FakeBucket(), Store(str(tmp_path / "a.db"))
    pw = "hunter2-Tr0ub4dor"
    old = req(NOW - 3600, "/login", body_sample="username=bob&password=" + pw)
    old["headers"] = [["Cookie", "session=" + pw]]
    key = put_file(b, "requests", NOW - 3600, [old])
    assert restore_history(s, b, 7 * DAY, 1000, NOW) == 1
    r = s.requests_after(0)[0]
    assert pw.encode() not in r["body_sample"] and pw not in r["headers_json"]
    assert b"username=bob&password=masked:" in r["body_sample"]
    # the masked copy next to it is the one to read
    s2 = Store(str(tmp_path / "b.db"))
    got = b.get(key)
    b.put(key.replace(".jsonl", ".m1.jsonl"), got[0])
    assert restore_history(s2, b, 7 * DAY, 1000, NOW) == 1


def test_database_from_before_masking_is_cleaned_once(tmp_path):
    from honeypot.masking import Masker
    path = str(tmp_path / "a.db")
    s, pw = Store(path), "hunter2-Tr0ub4dor"
    for i in range(3):
        s.add_request({"ts": NOW + i, "listener": "http", "src_ip": "8.8.8.8", "path": "/x", "query": "password=" + pw})
    m = Masker(b"k" * 32)
    assert s.mask_stored(m) == 3 and s.mask_stored(m) == 0
    for name in os.listdir(tmp_path):
        assert pw.encode() not in pathlib.Path(tmp_path / name).read_bytes(), name
