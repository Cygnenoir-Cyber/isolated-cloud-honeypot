"""The central forwarder Lambda, run from the code inlined in the template."""

from __future__ import annotations

import gzip
import io
import json
import os
import sys
import types

import pytest

from honeypot import cygne_access

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CENTRAL = "111111111111"


def forwarder_source() -> str:
    text = open(os.path.join(ROOT, "cloudformation", "honeypot.yaml"), encoding="utf-8").read()
    start = text.rfind("\n", 0, text.index("# BEGIN FORWARDER")) + 1
    end = text.index("# END FORWARDER")
    lines = text[start:end].splitlines()
    indent = len(lines[0]) - len(lines[0].lstrip())
    return "\n".join(line[indent:] for line in lines) + "\n"


class FakeS3:
    def __init__(self, objects):
        self.objects = objects
        self.puts = []
        self.deleted = []

    def get_object(self, Bucket, Key):
        return {"Body": io.BytesIO(self.objects[(Bucket, Key)])}

    def put_object(self, **kw):
        self.puts.append(kw)

    def delete_object(self, Bucket, Key):
        self.deleted.append(Key)


@pytest.fixture
def fwd(monkeypatch):
    monkeypatch.setenv("CENTRAL_ACCOUNT", CENTRAL)
    monkeypatch.setenv("CENTRAL_REGION", "us-east-1")
    monkeypatch.setenv("CENTRAL_BUCKET", "central-trail-bucket")
    fake = types.ModuleType("boto3")
    fake.client = lambda *a, **k: None
    monkeypatch.setitem(sys.modules, "boto3", fake)
    ns: dict = {}
    exec(compile(forwarder_source(), "forwarder", "exec"), ns)  # noqa: S102 - our own template code
    src = FakeS3({})
    dst = FakeS3({})
    ns["_src"], ns["_dst"] = src, dst
    return ns, src, dst


def event(key, bucket="honeypot-logs"):
    return {"Records": [{"s3": {"bucket": {"name": bucket}, "object": {"key": key}}}]}


def good_body(account=CENTRAL, region="us-east-1"):
    rec = cygne_access.record(target="honeypot", method="GET", route="/", status=200,
                              source_ip="203.0.113.1", account=account, region=region)
    return gzip.compress(json.dumps({"Records": [rec]}).encode())


def test_forwards_valid_file_with_fresh_key(fwd):
    ns, src, dst = fwd
    src.objects[("honeypot-logs", "outbox/central/a.json.gz")] = good_body()
    assert ns["handler"](event("outbox/central/a.json.gz"), None) == {"forwarded": 1}
    (put,) = dst.puts
    assert put["Bucket"] == "central-trail-bucket"
    assert cygne_access.KEY_RE.match(put["Key"])
    assert f"/AWSLogs/{CENTRAL}/CloudTrail/us-east-1/" in put["Key"]
    assert put["ACL"] == "bucket-owner-full-control" and put["ContentMD5"]
    assert src.deleted == ["outbox/central/a.json.gz"]


@pytest.mark.parametrize("body", [
    good_body(account="222222222222"),
    good_body(region="eu-west-1"),
    gzip.compress(b'{"Records": []}'),
    gzip.compress(b'{"Records": [{"eventSource": "s3.amazonaws.com"}]}'),
    gzip.compress(b"not json"),
    b"not gzip",
    gzip.compress(b" " * (65 * 1024 * 1024)),  # decompression bomb
], ids=["other-account", "other-region", "empty", "foreign-event", "not-json", "not-gzip", "bomb"])
def test_rejects_anything_else(fwd, body):
    ns, src, dst = fwd
    src.objects[("honeypot-logs", "outbox/central/b.json.gz")] = body
    assert ns["handler"](event("outbox/central/b.json.gz"), None) == {"forwarded": 0}
    assert dst.puts == [] and src.deleted == []


def test_ignores_other_prefixes(fwd):
    ns, src, dst = fwd
    assert ns["handler"](event("cygne-app-logs/x.json.gz"), None) == {"forwarded": 0}


def test_keys_sort_in_upload_order(fwd):
    ns, _, _ = fwd
    t = 1765000010.0
    keys = [ns["central_key"](t + i * 0.3) for i in range(100)]
    assert keys == sorted(keys) and all(cygne_access.KEY_RE.match(k) for k in keys)
