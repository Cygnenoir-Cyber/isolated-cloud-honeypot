"""Hourly self-test of the honeypot, run as an AWS Lambda outside the VPC.

Each run first checks what became of the last run's probes, then sends new
ones to the public address, the way an attacker would arrive:

  * a harmless path traversal request to each open listener;
  * logins with a made-up password, used once.

The probes carry one-time markers whose hashes the sensor was given an hour
earlier (selftest/control.json), so it files them as self-tests and never
counts them. The checks: every probe was recorded with its marker, matched
its rule, and no made-up password is in any capture or access log file or in
SQLite; the sensor's own checks passed; its clock agrees with S3; and its
outbound connection attempt shows as REJECT in the VPC flow logs.
"""

import datetime
import gzip
import hashlib
import json
import os
import re
import secrets
import socket
import ssl
import time
import urllib.parse

CONTROL_KEY = "selftest/control.json"
STATE_KEY = "selftest/state.json"
MARKER_HEADER = "X-Request-Id"
CLOCK_MAX_S = 300
STATUS_MAX_AGE_S = 3600
MAX_FILE = 32 * 1024 * 1024
FLOW_WAIT_S = 3600
FLOW_GIVE_UP_S = 6 * 3600
EGRESS_IP = "1.1.1.1"
# name, TLS, method, path, body kind, rule that must match
PROBES = (
    ("http", False, "GET", "/index.php?page=../../../../etc/passwd", None, "HP-0110"),
    ("https", True, "GET", "/index.php?page=../../../../etc/passwd", None, "HP-0110"),
    ("http-login", False, "POST", "/wp-login.php", "form", "HP-0120"),
    ("https-login", True, "POST", "/api/v1/auth/login", "json", "HP-0121"),
)
AGENTS = ("python-requests/2.32.3", "curl/8.5.0", "Go-http-client/1.1", "Mozilla/5.0 zgrab/0.x")

_client = None


def _s3():
    global _client
    if _client is None:
        import boto3

        _client = boto3.client("s3")
    return _client


def _now():
    return time.time()


def _env(name):
    return os.environ.get(name, "")


def _get(key):
    try:
        return _s3().get_object(Bucket=_env("BUCKET"), Key=key)
    except Exception as exc:  # noqa: BLE001 - a missing key is 404, or 403 without s3:ListBucket on it
        code = str(((getattr(exc, "response", None) or {}).get("Error") or {}).get("Code", ""))
        if code in ("NoSuchKey", "404", "NotFound", "AccessDenied", "403"):
            return None
        raise


def _get_json(key):
    """(document or {}, LastModified as a timestamp or None)"""
    got = _get(key)
    if got is None:
        return {}, None
    try:
        doc = json.loads(got["Body"].read(MAX_FILE).decode("utf-8"))
    except ValueError:
        return {}, None
    return (doc if isinstance(doc, dict) else {}), got["LastModified"].timestamp()


def _put_json(key, doc):
    _s3().put_object(Bucket=_env("BUCKET"), Key=key, Body=json.dumps(doc, sort_keys=True).encode("utf-8"),
                     ContentType="application/json", ServerSideEncryption="AES256")


def _list(prefix, start_after=""):
    keys, token = [], None
    while True:
        args = {"Bucket": _env("BUCKET"), "Prefix": prefix}
        if token:
            args["ContinuationToken"] = token
        elif start_after:
            args["StartAfter"] = start_after
        page = _s3().list_objects_v2(**args)
        keys += [o["Key"] for o in page.get("Contents", [])]
        token = page.get("NextContinuationToken")
        if not token:
            return keys


def _read(key):
    raw = _s3().get_object(Bucket=_env("BUCKET"), Key=key)["Body"].read(MAX_FILE)
    return gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw


def _days(start, end):
    """The dates from start to end as they appear in keys."""
    first, last = _utc(start).date(), _utc(end).date()
    return [(first + datetime.timedelta(n)).strftime("%Y/%m/%d/") for n in range((last - first).days + 1)]


def _utc(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc)


# -- sending ---------------------------------------------------------------------

def send(host, probe, marker, password):
    """One request on a new connection. Returns the HTTP status, 0 on failure."""
    _, tls, method, path, kind, _ = probe
    body = b""
    lines = ["%s %s HTTP/1.1" % (method, path), "Host: " + host, "User-Agent: " + secrets.choice(AGENTS),
             "Accept: */*", MARKER_HEADER + ": " + marker]
    if kind == "form":
        body = urllib.parse.urlencode({"log": "admin", "pwd": password, "wp-submit": "Log In"}).encode()
        lines.append("Content-Type: application/x-www-form-urlencoded")
    elif kind == "json":
        body = json.dumps({"username": "admin", "password": password}).encode()
        lines.append("Content-Type: application/json")
    lines += ["Content-Length: %d" % len(body), "Connection: close"] if body else ["Connection: close"]
    try:
        sock = socket.create_connection((host, 443 if tls else 80), timeout=10)
        try:
            if tls:
                ctx = ssl.create_default_context()
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
                ctx.check_hostname = False  # the decoy's certificate is self-signed
                ctx.verify_mode = ssl.CERT_NONE
                sock = ctx.wrap_socket(sock)
            sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode("ascii") + body)
            first = sock.recv(64)
        finally:
            sock.close()
    except OSError:
        return 0
    m = re.match(rb"HTTP/1\.[01] (\d{3})", first)
    return int(m.group(1)) if m else 0


# -- checking ----------------------------------------------------------------------

def check_records(state, bad):
    """The probes of the last run, as the sensor exported them."""
    t0 = _utc(state["at"] - 60)
    needles = [p["password"].encode() for p in state["probes"] if p.get("password")]
    stamp = t0.strftime("%Y%m%dT%H%M%S")
    days = _days(state["at"] - 60, _now())
    # A busy day has hundreds of files, so ask only for those since the probes.
    files = []
    for kind in ("requests", "connections"):
        for day in days:
            start = "captures/%s/%s%s_" % (_env("INSTANCE_ID"), day, kind)
            files += [(kind, k) for k in _list(start, start + stamp)]
    rows = {}
    for kind, key in files:
        data = _read(key)
        if any(n in data for n in needles):
            bad.append("password_in_captures")
        if kind == "requests":
            for line in data.split(b"\n"):
                if any(p["marker"].encode() in line for p in state["probes"]):
                    row = json.loads(line)
                    for p in state["probes"]:
                        if p["marker"].encode() in line:
                            rows[p["name"]] = row
    logs = "cygne-app-logs/AWSLogs/%s/CloudTrail/%s/" % (_env("ACCOUNT_ID"), _env("REGION"))
    for day in days:
        start = "%s%s%s_CloudTrail_%s_" % (logs, day, _env("ACCOUNT_ID"), _env("REGION"))
        for key in _list(start, start + stamp[:13]):
            if any(n in _read(key) for n in needles):
                bad.append("password_in_access_logs")
    for p in state["probes"]:
        row = rows.get(p["name"])
        if row is None:
            bad.append("missing_" + p["name"])
        elif row.get("operator") != 2:
            bad.append("counted_" + p["name"])
        elif p["rule"] not in str(row.get("rules_json")):
            bad.append("rule_" + p["name"])


def check_status(state, now, bad):
    """What the sensor says about itself, and its clock against S3."""
    status, written = _get_json("status/%s.json" % _env("INSTANCE_ID"))
    if not status or written is None or now - written > STATUS_MAX_AGE_S:
        bad.append("status_missing")
        return
    if abs(float(status.get("at") or 0) - written) > CLOCK_MAX_S:
        bad.append("clock")
    if status.get("release") != _env("RELEASE_SHA256"):
        bad.append("release")
    own = status.get("checks") if isinstance(status.get("checks"), dict) else {}
    bad += ["sensor_" + str(name)[:20] for name, c in sorted(own.items()) if not c.get("ok")]
    if "egress" not in own:
        bad.append("sensor_egress")
    else:
        check_flow_logs(state, float(own["egress"].get("at") or 0), now, bad)


def check_flow_logs(state, at, now, bad):
    """The outbound attempt must be in the flow logs, refused."""
    if state.get("egress_seen") == at or now - at < FLOW_WAIT_S:
        return
    base = "AWSLogs/%s/vpcflowlogs/%s/" % (_env("ACCOUNT_ID"), _env("REGION"))
    lo, hi = _utc(at - 900).strftime("%Y%m%dT%H%M"), _utc(at + 2700).strftime("%Y%m%dT%H%M")
    for day in sorted({_utc(at - 900).strftime("%Y/%m/%d/"), _utc(at + 2700).strftime("%Y/%m/%d/")}):
        for key in _list(base + day):
            m = re.search(r"_(\d{8}T\d{4})Z_", key)
            if not m or not lo <= m.group(1) <= hi:
                continue
            for line in _read(key).decode("ascii", "replace").split("\n"):
                f = line.split(" ")
                # Port 443 there and a client port here: a reply to a packet
                # with a forged source address is not an outbound attempt.
                if (len(f) > 12 and f[4] == EGRESS_IP and f[6] == "443" and f[5] not in ("80", "443")
                        and _env("INSTANCE_ID") in f):
                    if f[12] == "REJECT":
                        state["egress_seen"] = at
                    else:
                        bad.append("egress_accepted")
                        return
    if state.get("egress_seen") != at and now - at > FLOW_GIVE_UP_S:
        bad.append("egress_not_in_flow_logs")


def handler(event, context):
    now = _now()
    state, _ = _get_json(STATE_KEY)
    same = state.get("instance") == _env("INSTANCE_ID")
    result = state.get("result") if same and isinstance(state.get("result"), dict) else {}
    bad = []
    if same and state.get("probes"):
        check_records(state, bad)
        check_status(state, now, bad)
        failures = 0 if not bad else int(result.get("failures") or 0) + 1
        result = {"state": "failed" if bad else "passed", "at": round(now, 1), "failed": sorted(set(bad)),
                  "failures": failures, "last_pass": result.get("last_pass") if bad else round(now, 1)}
    else:
        if not same:  # a new instance: its probes start over
            state = {}
        result = {"state": "starting", "at": round(now, 1), "failed": [], "failures": 0, "last_pass": None}

    # Send this hour's probes with the markers announced by the last run.
    probes = []
    for probe, marker in zip(PROBES, state.get("next") or []):
        password = secrets.token_urlsafe(15) if probe[4] else ""
        status = send(_env("TARGET"), probe, marker, password)
        probes.append({"name": probe[0], "marker": marker, "password": password, "rule": probe[5], "status": status})
    markers = [secrets.token_hex(16) for _ in PROBES]
    _put_json(STATE_KEY, {"instance": _env("INSTANCE_ID"), "at": now, "probes": probes, "next": markers,
                          "result": result, "egress_seen": state.get("egress_seen")})
    _put_json(CONTROL_KEY, {"markers": [hashlib.sha256(m.encode()).hexdigest() for m in markers],
                            "passwords": [p["password"] for p in probes if p["password"]], "result": result})
    print(json.dumps({"result": result, "sent": [[p["name"], p["status"]] for p in probes]}))
    return result
