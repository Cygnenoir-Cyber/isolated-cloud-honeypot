"""The self-test function against a running app, the identity filter, and the
reporting function in dry-run."""

from __future__ import annotations

import base64
import gzip
import importlib.util
import json
import os
import pathlib
import re
import sys
import time

import pytest

from honeypot import checks, rules
from honeypot.identity_filter import IdentityFilter, country
from honeypot.selfcheck import SelfCheck, listening_ports
from honeypot.store import export_lines
from tests.fake_s3 import FakeS3
from tests.test_app import app, req, rows  # noqa: F401 - app is the fixture

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RULES = rules.load()
SENSOR = "cn-7f3k9q2m-s01"
IID = "i-0123456789abcdef0"
ACCOUNT = "123456789012"


def load(name):
    spec = importlib.util.spec_from_file_location("hp_lambda_" + name, os.path.join(ROOT, "lambdas", name + ".py"))
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


# -- self-test ------------------------------------------------------------------

@pytest.fixture
def st(app, monkeypatch):  # noqa: F811
    """The function, wired to the app's own bucket folder and local ports."""
    mod = load("selftest")
    s3 = FakeS3(os.path.join(app.out, "regional"))
    monkeypatch.setattr(mod, "_client", s3)
    for k, v in {"BUCKET": "regional", "ACCOUNT_ID": "000000000000", "REGION": "eu-north-1", "INSTANCE_ID": "i-test",
                 "RELEASE_SHA256": "", "TARGET": "127.0.0.1"}.items():
        monkeypatch.setenv(k, v)
    real = mod.socket.create_connection
    ports = {80: app.http_port, 443: app.https_port}
    monkeypatch.setattr(
        mod.socket, "create_connection", lambda a, *r, **kw: real((a[0], ports.get(a[1], a[1])), *r, **kw)
    )
    # The probes come from 127.0.0.1 here; that is all these checks may object to.
    app.selfcheck._probe = lambda: False
    app.selfcheck._ports = lambda: {app.cfg.http_port, app.cfg.https_port}
    mod.app = app
    mod.s3 = s3
    return mod


def sensor_turn(app, logs=False):  # noqa: F811
    time.sleep(0.2)
    app.selfcheck.sync()
    app.selfcheck.egress()
    app.selfcheck.write_status()
    app.export_captures()
    if logs:  # once per test: the batcher waits for the next minute otherwise
        app.batcher.flush(force=True)


def test_selftest_full_cycle(st):
    app = st.app  # noqa: F811
    assert st.handler({}, None)["state"] == "starting"
    sensor_turn(app)
    assert app.info()["data"] == "no self-test has passed yet"
    st.handler({}, None)  # sends the probes announced before
    got = rows(app)
    assert len(got) == 4 and all(r["operator"] == 2 for r in got)
    sent = json.loads(st.s3.bucket.get(st.STATE_KEY)[0])["probes"]
    assert all(p["status"] in (401, 404) for p in sent), sent
    sensor_turn(app, logs=True)
    result = st.handler({}, None)
    assert result["state"] == "passed" and result["failures"] == 0 and result["last_pass"], result
    app.selfcheck.sync()
    assert app.selfcheck.last_pass == result["last_pass"] and not app.selfcheck.unverified
    assert app.info()["data"] == "verified"
    # self-tests are not in the attacker statistics
    assert app.store.rule_counts(0) == []
    # the made-up passwords are nowhere on the sensor's side
    for p in sent:
        if p["password"]:
            for r in got:
                assert p["password"] not in json.dumps(r, default=str)


def test_marker_works_once(st):
    app = st.app  # noqa: F811
    st.handler({}, None)
    app.selfcheck.sync()
    marker = json.loads(st.s3.bucket.get(st.STATE_KEY)[0])["next"][0]
    for _ in range(2):
        req(app, "GET", "/", headers={"X-Request-Id": marker})
    req(app, "GET", "/", headers={"X-Request-Id": "guess"})
    app.selfcheck._etag = None
    app.selfcheck.sync()  # reading the same list again does not revive it
    req(app, "GET", "/", headers={"X-Request-Id": marker})
    assert [r["operator"] for r in rows(app)] == [2, 0, 0, 0]


def test_two_failures_mark_data_unverified_until_a_pass(st):
    app = st.app  # noqa: F811
    st.handler({}, None)
    sensor_turn(app)
    st.handler({}, None)  # probes sent
    # nothing is exported: the sensor looks dead
    one = st.handler({}, None)
    assert one["state"] == "failed" and "missing_http" in one["failed"] and one["failures"] == 1
    app.selfcheck.sync()
    assert not app.selfcheck.unverified
    assert st.handler({}, None)["failures"] == 2
    app.selfcheck.sync()
    assert app.selfcheck.unverified
    req(app, "GET", "/")
    assert rows(app)[-1]["unverified"] == 1
    st.handler({}, None)  # fresh markers are known now
    sensor_turn(app)
    st.handler({}, None)
    sensor_turn(app)
    assert st.handler({}, None)["state"] == "passed"
    app.selfcheck.sync()
    assert not app.selfcheck.unverified


def test_a_password_on_disk_fails_the_check(st):
    app = st.app  # noqa: F811
    app.selfcheck.scan(["Known-pass-1"])
    assert app.selfcheck.own["password"]["ok"]
    app.store.add_request({"ts": time.time(), "listener": "http", "src_ip": "8.8.8.8", "path": "/Known-pass-1"})
    app.selfcheck.scan(["Known-pass-1"])
    assert not app.selfcheck.own["password"]["ok"] and app.selfcheck.unverified


def flow_line(action, at):
    return (f"2 000000000000 eni-1 10.0.0.4 1.1.1.1 40000 443 6 3 180 {at} {at + 60} {action} OK vpc-1 subnet-1 "
            "i-test 2 IPv4 10.0.0.4 1.1.1.1 eu-north-1 egress 8")


@pytest.mark.parametrize("action,age,expect", [
    ("REJECT", 7200, []), ("ACCEPT", 7200, ["egress_accepted"]), (None, 7200, []),
    (None, 8 * 3600, ["egress_not_in_flow_logs"]), ("ACCEPT", 60, []),
])
def test_flow_logs_show_the_refused_attempt(st, action, age, expect):
    now = time.time()
    at = now - age
    if action:
        t = time.gmtime(at + 600)
        st.s3.bucket.put(
            "AWSLogs/000000000000/vpcflowlogs/eu-north-1/{}/000000000000_vpcflowlogs_eu-north-1_fl-1_{}Z_a.log.gz".format(
                time.strftime("%Y/%m/%d", t), time.strftime("%Y%m%dT%H%M", t)
            ),
            gzip.compress(("version account-id\n" + flow_line(action, at)).encode()),
        )
    bad, state = [], {}
    st.check_flow_logs(state, at, now, bad)
    assert bad == expect and (state.get("egress_seen") == at) == (action == "REJECT")


def test_open_ports_from_proc(tmp_path):
    f = tmp_path / "tcp"
    f.write_text("  sl  local_address rem_address   st\n"
                 "   0: 00000000:0050 00000000:0000 0A\n   1: 0100007F:1F90 00000000:0000 0A\n"
                 "   2: 0400000A:01BB 08080808:9999 01\n")
    assert listening_ports((str(f),)) == {80}
    assert listening_ports((str(tmp_path / "none"),)) is None


def test_reachable_internet_marks_unverified(app):  # noqa: F811
    sc = SelfCheck(app, probe=lambda: True)
    sc.egress()
    assert sc.unverified


# -- identity filter ----------------------------------------------------------------

VALUES = ["203.0.113.77", "10.9.8.7", ACCOUNT, IID, "honeypot-logs-123456789012-eu-north-1", "Quillo Vantage",
          "www.quillo.example", "ip-10-9-8-7.eu-north-1.compute.internal", "eu-north-1"]


def _encodings(v):
    raw = v.encode()
    yield from (v, v.upper(), v.lower(), "".join(f"%{b:02X}" for b in raw), raw.hex(), raw.hex().upper(),
                "".join(f"\\x{b:02x}" for b in raw))
    for pre in (b"", b"a", b"ab"):
        yield base64.b64encode(pre + raw + b"zz").decode()
        yield base64.urlsafe_b64encode(pre + raw).decode().rstrip("=")
    yield base64.b64encode(base64.b64encode(raw)).decode()
    yield "%25" + "%25".join(f"{b:02x}" for b in raw)


@pytest.mark.parametrize("value", VALUES)
def test_no_identity_value_gets_through_in_any_form(value):
    f = IdentityFilter(VALUES, SENSOR)
    for form in _encodings(value):
        s = "GET /x?a=" + form + "&b=1"
        out = f.text(s)
        assert (out != s and form not in out) or f.leaks(out), form
        assert value.lower() not in out.lower(), form


def test_ip_in_number_forms_and_arns():
    f = IdentityFilter(VALUES, SENSOR)
    n = (203 << 24) + (113 << 8) + 77
    for form in (str(n), hex(n), "0xcb.0x0.0x71.0x4d", "203-0-113-77", "77.113.0.203", "::ffff:cb00:714d",
                 "arn:aws:iam::123456789012:role/x", "ec2-203-0-113-77.eu-north-1.compute.amazonaws.com"):
        out = f.text("http://" + form + "/")
        assert SENSOR in out and not f.leaks(out), form


def test_ordinary_text_is_untouched():
    f = IdentityFilter(VALUES, SENSOR)
    for s in ("/wp-login.php", "Mozilla/5.0 (X11; Linux x86_64)", "id=1'+or+1=1", "8.8.8.8", "admin"):
        assert f.text(s) == s and not f.leaks(s)


def test_country():
    assert (country("eu-north-1"), country("ap-south-1"), country("xx-new-9")) == ("SE", "IN", "ZZ")


# -- reporting ------------------------------------------------------------------------

NOW = 1798000000.0


def row(ts=NOW - 60, method="GET", path="/", query=None, headers=(), body=None, **kw):
    r = {"ts": ts, "listener": "https", "src_ip": "8.8.4.4", "src_port": 40000, "method": method, "path": path,
         "query": query, "route": "/{unmatched}", "status": 404, "auth": "none", "operator": 0, "unverified": 0,
         "headers_json": json.dumps([list(h) for h in headers]), "body_sample": body, "session_id": "ab" * 8,
         "rules_version": RULES.version, "ua_class": "script", "ua_family": "curl", "user_agent": "curl/8",
         "last_pass": NOW - 900, "held": None}
    r.update(kw)
    r["rules_json"] = json.dumps(RULES.match(r))
    return r


@pytest.fixture
def rp(tmp_path, monkeypatch):
    mod = load("report")
    s3 = FakeS3(tmp_path)
    monkeypatch.setattr(mod, "_client", s3)
    clock = [NOW - 600]
    monkeypatch.setattr(mod, "_now", lambda: clock[0])
    for k, v in {"BUCKET": "honeypot-logs-123456789012-eu-north-1", "ACCOUNT_ID": ACCOUNT, "REGION": "eu-north-1",
                 "INSTANCE_ID": IID, "RELEASE_SHA256": "ab" * 32, "SENSOR_ID": SENSOR, "PUBLIC_IP": "203.0.113.77",
                 "PRIVATE_IP": "10.9.8.7", "VPC_ID": "vpc-0aaaaaaaaaaaaaaa1", "SUBNET_ID": "subnet-0aaaaaaaaaaaaaaa1",
                 "SECURITY_GROUP_ID": "sg-0aaaaaaaaaaaaaaa1", "STACK_NAME": "my-trap"}.items():
        monkeypatch.setenv(k, v)

    def status(**kw):
        doc = {"identity": ["Quillo Vantage"], "at": NOW + 30 * 86400, "operators": []}
        s3.bucket.put(f"status/{IID}.json", json.dumps(dict(doc, **kw)).encode())

    status()
    mod.status = status
    mod.s3, mod.clock, mod.n = s3, clock, 0

    def put(rows_, kind="requests", ts=NOW - 30):
        mod.n += 1
        t = time.gmtime(ts)
        body = "\n".join(export_lines(rows_, kind)) + "\n"
        s3.bucket.put("captures/{}/{}/{}_{}Z_{:08x}.m1.jsonl.gz".format(
            IID, time.strftime("%Y/%m/%d", t), kind, time.strftime("%Y%m%dT%H%M%S", t), mod.n),
            gzip.compress(body.encode()))

    def reports():
        return [json.loads(s3.bucket.get(k)[0]) for k in s3.bucket.list("reports/preview/")]

    mod.put, mod.reports = put, reports
    mod.handler({}, None)  # switched on now
    clock[0] = NOW
    return mod


def validate(doc):
    import jsonschema
    schema = json.loads(pathlib.Path(os.path.join(ROOT, "schemas", "cygne-report-1.json")).read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker()).validate(doc)


def test_logins_and_exploits_one_by_one_the_rest_counted(rp):
    rp.put([row(path="/a"), row(path="/.env"), row(path="/x", query="f=../../etc/passwd", ua_family="censys"),
            row(method="POST", path="/wp-login.php", body=b"log=admin&pwd=masked:7:0123456789abcdef",
                attempted_user="admin")])
    rp.put([{"ts": NOW - 50, "listener": "http", "src_ip": "8.8.4.4", "src_port": 1, "kind": "idle"}], "connections")
    rp.handler({}, None)
    (doc,) = rp.reports()
    validate(doc)
    assert [o["type"] for o in doc["observations"]] == ["exploit", "login"]
    assert doc["observations"][0]["research_scanner"] == "censys"
    assert "masked:7:0123456789abcdef" in doc["observations"][1]["body"]
    rp.clock[0] = NOW + 7200  # the hour is over
    rp.handler({}, None)
    last = rp.reports()[-1]
    validate(last)
    assert [(o["port"], o["count"]) for o in last["observations"]] == [(443, 2), (80, 1)]
    assert last["observations"][0]["rules"] == {"HP-0100": 1}
    assert last["sequence"] == 2
    import hashlib
    first = rp.s3.bucket.get("reports/preview/00000001.json")[0]
    assert last["previous_sha256"] == hashlib.sha256(first).hexdigest()


def test_nothing_names_the_sensor(rp):
    b64 = base64.b64encode(b"x=203.0.113.77;").decode()
    rp.put([row(path="/x", query="f=../../etc/passwd&h=203.0.113.77&c=" + b64 + "&n=quillo%20vantage"),
            row(path="/../../etc/passwd", headers=[("Host", "203.0.113.77")], user_agent="my-trap " + ACCOUNT)])
    rp.handler({}, None)
    (doc,) = rp.reports()
    text = json.dumps(doc).lower()
    for v in ("203.0.113.77", ACCOUNT, "my-trap", "quillo", "eu-north-1", b64.lower(), IID):
        assert v not in text, v
    assert doc["country"] == "SE" and SENSOR in doc["observations"][0]["query"]


def test_deep_encodings_are_held(rp):
    deep = base64.b64encode(base64.b64encode(b"Quillo Vantage 203.0.113.77")).decode()
    rp.put([row(path="/x", query="f=../../etc/passwd&c=" + deep), row(path="/x", query="f=../../etc/passwd")])
    rp.handler({}, None)
    (doc,) = rp.reports()
    assert len(doc["observations"]) == 1 and doc["held"] == {"identity": 1}


@pytest.mark.parametrize(
    "change,reason",
    [
        ({"operator": 1}, None),
        ({"operator": 2}, None),
        ({"held": "time"}, "failed_check"),
        ({"unverified": 1}, "unverified"),
        ({"unverified": None}, "unverified"),
        ({"rules_version": "2020.1.1"}, "rules_version"),
        ({"src_ip": "10.0.0.1"}, "failed_check"),
        ({"rules_json": "[]"}, "failed_check"),
    ],
)
def test_records_that_must_stay(rp, change, reason):
    bad = row(path="/x", query="f=../../etc/passwd")
    bad.update(change)
    rp.put([bad, row(path="/x", query="f=../../etc/shadow&f=../../etc/passwd")])
    rp.handler({}, None)
    (doc,) = rp.reports()
    assert len(doc["observations"]) == 1
    assert doc["held"] == ({reason: 1} if reason else {})


def test_starts_when_switched_on_and_never_repeats(rp):
    rp.put([row(ts=NOW - 5000, path="/x", query="f=../../etc/passwd")], ts=NOW - 5000)
    rp.handler({}, None)
    assert rp.reports() == []
    rp.put([row(path="/x", query="f=../../etc/passwd")])
    rp.handler({}, None)
    rp.handler({}, None)
    assert len(rp.reports()) == 1


def test_keeps_its_place_when_a_write_fails(rp, monkeypatch):
    rp.put([row(path="/x", query="f=../../etc/passwd")])
    real = rp.s3.put_object

    def fail(**kw):
        if kw["Key"] == rp.STATE_KEY:
            raise OSError("no")
        real(**kw)
    monkeypatch.setattr(rp.s3, "put_object", fail)
    with pytest.raises(OSError):
        rp.handler({}, None)
    monkeypatch.setattr(rp.s3, "put_object", real)
    rp.handler({}, None)
    assert [d["sequence"] for d in rp.reports()] == [1]


def test_daily_quota(rp):
    rp.put([row(ts=NOW - 60 + i / 1000, path="/x", query=f"f=../../etc/passwd&i={i}",
                src_ip=f"9.9.9.{i % 10 + 1}") for i in range(230)])
    rp.handler({}, None)
    rp.put([row(path="/y", query="f=../../etc/passwd")])
    rp.handler({}, None)
    (doc,) = rp.reports()
    validate(doc)
    assert len(doc["observations"]) == 200


def test_cursor_moves_on_and_reads_every_file(rp):
    for day in range(6):
        rp.clock[0] = NOW + day * 86400
        for i in range(3):
            ts = rp.clock[0] - 100 + i
            rp.put([row(ts=ts, path="/x", query="f=../../etc/passwd")], ts=ts)
            rp.put([{"ts": ts, "listener": "http", "src_ip": "8.8.4.4", "src_port": 1, "kind": "idle"}],
                   "connections", ts=ts)
        rp.handler({}, None)
    events = [o for d in rp.reports() for o in d["observations"] if o["type"] == "exploit"]
    assert len(events) == 18
    state = json.loads(rp.s3.bucket.get(rp.STATE_KEY)[0])
    assert len(state["recent"]) <= 18


def test_report_function_cannot_send():
    text = pathlib.Path(os.path.join(ROOT, "lambdas", "report.py")).read_text(encoding="utf-8")
    assert not re.search(r"https?://|urllib|http\.client|import socket|import requests", text)


def test_report_zip_runs_alone(tmp_path):
    """The zip has every module the function imports."""
    import subprocess
    import zipfile
    sys.path.insert(0, os.path.join(ROOT, "scripts"))
    import build_lambda
    path, sha = build_lambda.build_zip("report", str(tmp_path))
    assert build_lambda.build_zip("report", str(tmp_path / "b"))[1] == sha
    with zipfile.ZipFile(path) as z:
        z.extractall(tmp_path / "x")
    p = subprocess.run(
        [
            sys.executable,
            "-I",
            "-c",
            ("import sys; sys.path.insert(0, sys.argv[1]); import report; print(report.rules.load().version)"),
            str(tmp_path / "x"),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p.stdout.strip() == RULES.version, p.stderr
    assert checks.PRIVATE  # the module the zip shares
