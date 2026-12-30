from __future__ import annotations

import gzip
import json
import os

import pytest

from honeypot import cygne_access as ca

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ACCT, REGION = "000000000000", "eu-north-1"


def make(**kw):
    base = {"target": "honeypot", "method": "GET", "route": "/", "status": 200, "source_ip": "203.0.113.9",
                "account": ACCT, "region": REGION}
    base.update(kw)
    return ca.record(**base)


def test_minimal_record_validates(record_validator):
    record_validator.validate(make())


def test_full_record_validates(record_validator):
    rec = make(method="POST", route="/api/v1/auth/login", status=401, path="/api/v1/auth/login",
               query="password=x&next=/home", user_agent="curl/8.5.0", env="prod",
               latency_ms=12.34, response_bytes=31, user="admin", auth="failed", actor="op-abc",
               client={"first_party": False, "name": "curl", "kind": "cli"}, dst="auth",
               tags={"listener": "https", "ja4": "t13d1516h2_8daaf6152771_02713d6af862"})
    record_validator.validate(rec)
    assert rec["eventName"] == "POST /api/v1/auth/login"
    assert rec["errorCode"] == "401"
    assert rec["additionalEventData"]["cygne"]["query"] == "password=REDACTED&next=/home"


def test_error_code_only_for_failures(record_validator):
    for status in (101, 200, 302, 399):
        rec = make(status=status)
        assert "errorCode" not in rec
        record_validator.validate(rec)
    for status in (400, 404, 429, 500, 599):
        rec = make(status=status)
        assert rec["errorCode"] == str(status)
        record_validator.validate(rec)


def test_schema_rejects_what_the_format_forbids(record_validator):
    bad = make(status=404)
    del bad["errorCode"]
    assert not record_validator.is_valid(bad)
    bad = make()
    bad["additionalEventData"]["cygne"]["unknown"] = 1
    assert not record_validator.is_valid(bad)


@pytest.mark.parametrize("kw", [
    {"target": "Bad Target"}, {"method": "get"}, {"method": "G3T"}, {"status": 99},
    {"status": True}, {"account": "12345"}, {"region": "EU"}, {"auth": "maybe"},
    {"dst": "admin"}, {"source_ip": ""}, {"route": ""},
    {"client": {"kind": "robot"}},
])
def test_record_refuses_bad_fields(kw):
    with pytest.raises(ValueError):
        make(**kw)


def test_long_fields_are_clipped(record_validator):
    rec = make(path="/" + "a" * 9000, query="q=" + "b" * 9000, user_agent="u" * 5000,
               route="/" + "r" * 3000, tags={"t": "v" * 999})
    record_validator.validate(rec)
    assert len(json.dumps(rec)) < ca.MAX_RECORD_BYTES


def test_redact_query():
    assert ca.redact_query("a=1&token=abc&API_KEY=z&sig=1&x-amz-signature=q") == \
        "a=1&token=REDACTED&API_KEY=REDACTED&sig=REDACTED&x-amz-signature=REDACTED"
    assert ca.redact_query("") is None
    assert ca.redact_query("?&&") is None
    assert ca.redact_query("access%5Ftoken=1") == "access%5Ftoken=REDACTED"


def test_object_key_matches_contract():
    for now in (0.0, 1765000000.123, 1765000059.999):
        key = ca.object_key(ACCT, REGION, now)
        assert ca.KEY_RE.match(key), key


def test_sortable_suffix_orders_within_a_minute():
    base = 1765000020.0  # 20 s into a minute
    keys = [ca.object_key(ACCT, REGION, base + i * 0.25) for i in range(150)]
    assert keys == sorted(keys)


def test_restamp_changes_only_account_and_region(record_validator):
    rec = make()
    out = ca.restamp(rec, "111111111111", "us-east-1")
    assert out["recipientAccountId"] == "111111111111" and out["awsRegion"] == "us-east-1"
    assert rec["recipientAccountId"] == ACCT
    record_validator.validate(out)


class Clock:
    def __init__(self, t):
        self.t = t

    def __call__(self):
        return self.t


def test_batcher_interval_once_per_minute_and_per_destination(file_validator):
    written = {"a": [], "b": []}
    clock = Clock(1765000000.0)
    dests = [
        ca.Destination("a", ACCT, REGION, lambda k, b: written["a"].append((k, b))),
        ca.Destination("b", "111111111111", "us-east-1", lambda k, b: written["b"].append((k, b))),
    ]
    b = ca.Batcher(dests, interval=60, clock=clock)
    b.add(make())
    assert b.flush() == []  # not due yet
    clock.t += 61
    keys = b.flush()
    assert len(keys) == 2
    for files in written.values():
        for _, body in files:
            doc = json.loads(gzip.decompress(body))
            file_validator.validate(doc)
    _, body_b = written["b"][0]
    assert json.loads(gzip.decompress(body_b))["Records"][0]["recipientAccountId"] == "111111111111"
    assert ca.KEY_RE.match(written["a"][0][0])


def test_batcher_never_twice_in_same_minute():
    seen = []
    clock = Clock(1765000000.0)  # start of a minute
    b = ca.Batcher([ca.Destination("a", ACCT, REGION, lambda k, body: seen.append(k))],
                   interval=60, clock=clock, max_buffer_bytes=10 ** 7)
    b.add(make())
    clock.t += 60.5
    assert len(b.flush()) == 1
    b.add(make())
    clock.t += 60  # next file is due again, but in a later minute: allowed
    assert len(b.flush()) == 1
    minutes = [k.rsplit("_", 2)[1] for k in seen]
    assert len(set(minutes)) == len(minutes)


def test_batcher_keeps_records_when_sink_fails():
    calls = {"n": 0}
    out = []

    def flaky(key, body):
        calls["n"] += 1
        if calls["n"] == 1:
            raise OSError("S3 down")
        out.append(json.loads(gzip.decompress(body)))

    errors = []
    clock = Clock(1765000000.0)
    b = ca.Batcher([ca.Destination("a", ACCT, REGION, flaky)], interval=60, clock=clock,
                   on_error=lambda where, exc: errors.append(where))
    b.add(make())
    clock.t += 61
    assert b.flush() == []
    assert errors == ["a"]
    b.add(make(route="/second"))
    clock.t += 61
    assert len(b.flush()) == 1
    assert [r["eventName"] for r in out[0]["Records"]] == ["GET /", "GET /second"]


def test_batcher_bounds_its_buffer():
    b = ca.Batcher([ca.Destination("a", ACCT, REGION, lambda k, body: None)], interval=60,
                   max_buffer_bytes=2000)
    results = [b.add(make()) for _ in range(20)]
    assert results.count(False) > 0 and b.dropped == results.count(False)


def test_reference_examples_still_validate(file_validator):
    """The schema we vendor accepts what we emit, and is the real one."""
    with open(os.path.join(ROOT, "schemas", "cygne-access-1.json"), encoding="utf-8") as fh:
        schema = json.load(fh)
    assert schema["$id"] == "urn:cygne:schema:cygne-access-1"
    doc = {"Records": [make(), make(status=403, auth="forged")]}
    file_validator.validate(doc)
