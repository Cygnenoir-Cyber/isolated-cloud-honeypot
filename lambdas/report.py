"""Builds shared-intelligence reports, run as an AWS Lambda every 5 minutes.

Dry-run only: what a report would contain is written to reports/preview/ in
the operator's own bucket and goes nowhere else. There is no platform
address, no key and no network code in this function. It exists only when
the stack was deployed with --reporting dry-run.

Input: the masked capture files the sensor exports. Records that failed a
check, self-tests, the operator's own requests and unverified data are left
out. Logins and exploits are listed one by one; everything else is counted
per source address and port for each hour.
"""

import datetime
import gzip
import hashlib
import json
import os
import re
import secrets
import time

from honeypot import checks, restore, rules
from honeypot.identity_filter import IdentityFilter, country
from honeypot.masking import Masker

SCHEMA = "cygne.report/1"
STATE_KEY = "reports/state.json"
PREVIEW_PREFIX = "reports/preview/"
DAILY_QUOTA = 200  # logins and exploits sent one by one; the rest goes out as counts
SOURCE_QUOTA = 50  # of those, from one address, so a noisy one does not hide the others
MAX_ITEMS = 200  # in one report; more counts wait for the next run
ROLLUP_WAIT_S = 1200  # an hour closes this long after it ends: exports lag
MAX_FILES = 40
MAX_ROLLUPS = 5000
# Cut after filtering, so that a cut never leaves part of an address behind.
CLIP = {"path": 1024, "query": 1024, "user_agent": 512, "username": 128, "body": 1024}
RUN_LIMIT_S = 90
VISITOR_TEXT = ("method", "path", "query", "user_agent", "username", "body")
RESEARCH = {"censys", "expanse", "internet-measurement", "shodan", "binaryedge", "leakix", "odin", "modat"}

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


def _missing(exc):
    code = str(((getattr(exc, "response", None) or {}).get("Error") or {}).get("Code", ""))
    return code in ("NoSuchKey", "404", "NotFound", "AccessDenied", "403")


def _get_json(key):
    try:
        raw = _s3().get_object(Bucket=_env("BUCKET"), Key=key)["Body"].read()
    except Exception as exc:  # noqa: BLE001
        if _missing(exc):
            return {}
        raise
    doc = json.loads(raw.decode("utf-8"))
    return doc if isinstance(doc, dict) else {}


def _put(key, body):
    _s3().put_object(Bucket=_env("BUCKET"), Key=key, Body=body, ContentType="application/json",
                     ServerSideEncryption="AES256")


def _iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def canonical(doc):
    return json.dumps(doc, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def identity(status):
    """Everything that would name this sensor or its owner."""
    out = [_env(k) for k in ("ACCOUNT_ID", "BUCKET", "INSTANCE_ID", "PUBLIC_IP", "PRIVATE_IP", "VPC_ID", "SUBNET_ID",
                             "SECURITY_GROUP_ID", "STACK_NAME", "REGION")]
    out += [str(v) for v in status.get("identity") or []]
    if _env("PUBLIC_IP") and _env("REGION"):
        dashed = _env("PUBLIC_IP").replace(".", "-")
        out += ["ec2-" + dashed, "ip-" + _env("PRIVATE_IP").replace(".", "-")]
    return [v for v in out if v]


def new_keys(state, until):
    """Capture files after the cursor, oldest first, written before until."""
    base = "captures/%s/" % _env("INSTANCE_ID")
    args = {"Bucket": _env("BUCKET"), "Prefix": base, "StartAfter": state["cursor"]}
    keys = []
    for _ in range(10):  # the cursor is at most three days back: a few thousand files
        page = _s3().list_objects_v2(**args)
        keys += [o["Key"] for o in page.get("Contents", [])]
        if not page.get("NextContinuationToken"):
            break
        args["ContinuationToken"] = page["NextContinuationToken"]
    # Both kinds of a day sort apart, so follow each day's files by time.
    done = set(state["recent"])
    stamp = datetime.datetime.fromtimestamp(until, datetime.timezone.utc).strftime("%Y%m%dT%H%M%S")
    fresh = [k for k in keys if restore.KEY_RE.match(k) and k.endswith(restore.MASKED_SUFFIX) and k not in done
             and restore.KEY_RE.match(k).group(5)[:15] <= stamp]
    return sorted(fresh, key=lambda k: restore.KEY_RE.match(k).group(5))[:MAX_FILES]


def read_rows(key):
    raw = _s3().get_object(Bucket=_env("BUCKET"), Key=key)["Body"].read()
    return [json.loads(line) for line in gzip.decompress(raw).decode("utf-8").split("\n") if line.strip()]


def skip_reason(row, rs, now):
    """Why a request row is not reported, or None. Runs the checks again."""
    if row.get("operator") != 0:
        return "not_a_visitor"
    if row.get("held"):
        return "failed_check"
    if row.get("unverified") != 0 or not row.get("last_pass"):
        return "unverified"
    if row.get("rules_version") != rs.version:
        return "rules_version"
    if checks.check_record(row, rs, min(now, float(row["ts"]) + 3600)):
        return "failed_check"
    return None


def port_of(row):
    return 80 if str(row.get("listener")) == "http" else 443


def event(row, found, rs):
    kinds = {rs.rules[m["id"]]["kind"] for m in found}
    body = row.get("body_sample") or b""
    out = {
        "type": "exploit" if "exploit" in kinds else "login", "time": _iso(row["ts"]),
        "source_ip": row["src_ip"], "source_port": row["src_port"], "port": port_of(row),
        "method": row.get("method") or "", "path": row.get("path") or "",
        "query": row.get("query") or "", "user_agent": row.get("user_agent") or "",
        "username": row.get("attempted_user") or "", "body": body.decode("latin-1"),
        "ja4": row.get("ja4") or "", "client": row.get("ua_class") or "unknown",
        "rules": [{"id": m["id"], "version": m["version"], "match": m["match"], "field": m["field"],
                   "attack": rs.rules[m["id"]]["attack"], "cwe": rs.rules[m["id"]]["cwe"],
                   "cve": rs.rules[m["id"]]["cve"]} for m in found],
        "planted_secret": row.get("canary_label") or "",
        "last_self_test": _iso(row["last_pass"]) if row.get("last_pass") else "",
    }
    if row.get("ua_family") in RESEARCH:
        out["research_scanner"] = row["ua_family"]
    return out


def add_rollup(state, row, found):
    hour = int(float(row["ts"]) // 3600 * 3600)
    key = "%d|%s|%d" % (hour, row["src_ip"], port_of(row))
    r = state["rollups"].get(key)
    if r is None:
        if len(state["rollups"]) >= MAX_ROLLUPS:
            state["held"]["rollup_limit"] = state["held"].get("rollup_limit", 0) + 1
            return
        r = state["rollups"][key] = {"count": 0, "rules": {}, "first": row["ts"], "last": row["ts"], "scanner": ""}
    r["count"] += 1
    r["first"], r["last"] = min(r["first"], row["ts"]), max(r["last"], row["ts"])
    for m in found:
        r["rules"][m["id"]] = r["rules"].get(m["id"], 0) + 1
    if row.get("ua_family") in RESEARCH:
        r["scanner"] = row["ua_family"]


def closed_rollups(state, now, operators, room):
    out = []
    for key in sorted(state["rollups"]):
        if key.split("|")[1] in operators:  # signed in after it was counted
            del state["rollups"][key]
            continue
        if len(out) >= room:
            continue
        hour, ip, port = key.split("|")
        if int(hour) + 3600 + ROLLUP_WAIT_S > now:
            continue
        r = state["rollups"].pop(key)
        item = {"type": "connections", "hour": _iso(int(hour)), "source_ip": ip, "port": int(port),
                "count": r["count"], "first": _iso(r["first"]), "last": _iso(r["last"]), "rules": r["rules"]}
        if r["scanner"]:
            item["research_scanner"] = r["scanner"]
        out.append(item)
    return out


def finish(items, sessions, flt, held):
    """Mask again, filter, hash what is left, and hold what still leaks."""
    masker = Masker(secrets.token_bytes(32))
    out = []
    for item, session in zip(items, sessions):
        source = item.pop("source_ip")
        if any(source == v for v in flt.values):
            held["identity"] = held.get("identity", 0) + 1
            continue
        if item["type"] != "connections":
            body = item["body"].encode("latin-1", "replace")
            m = masker.request(item["path"], item["query"], [["User-Agent", item["user_agent"]]], body, trust=True)
            item.update(path=m.path, query=m.query, user_agent=m.headers[0][1], body=m.body.decode("latin-1"))
        # Only text that came from the visitor can name the sensor; the other
        # fields are ours and have fixed values.
        for k in VISITOR_TEXT:
            if k in item:
                item[k] = flt.text(item[k])
        for r in item["rules"] if isinstance(item["rules"], list) else []:
            r["match"] = flt.text(r["match"])
        if any(flt.leaks(s) for s in visitor_text(item)):
            held["identity"] = held.get("identity", 0) + 1
            continue
        for k, size in CLIP.items():
            if k in item:
                item[k] = item[k][:size]
        item["source_ip"] = source
        if session:
            item["session_sha256"] = hashlib.sha256(
                ("%s|%s|%s" % (_env("SENSOR_ID"), session, source)).encode("utf-8")).hexdigest()
        item["sha256"] = hashlib.sha256(canonical(item)).hexdigest()
        out.append(item)
    return out


def visitor_text(item):
    out = [item[k] for k in VISITOR_TEXT if k in item]
    return out + [r["match"] for r in item["rules"] if isinstance(r, dict)]


def handler(event_, context):
    now = _now()
    t0 = time.monotonic()
    status = _get_json("status/%s.json" % _env("INSTANCE_ID"))
    if not status.get("identity"):
        print(json.dumps({"skipped": "the sensor has not said yet which names it uses"}))
        return {"written": 0}
    state = _get_json(STATE_KEY)
    if state.get("instance") != _env("INSTANCE_ID"):
        # A new sensor, or reporting was just switched on: start from now.
        start = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
        state = {"instance": _env("INSTANCE_ID"), "since": now, "recent": [], "rollups": {}, "held": {},
                 "cursor": "captures/%s/%s" % (_env("INSTANCE_ID"), start.strftime("%Y/%m/%d/")),
                 "sequence": state.get("sequence", 0), "previous": state.get("previous", ""),
                 "day": state.get("day", ""), "sent_today": state.get("sent_today", 0)}
    today = time.strftime("%Y-%m-%d", time.gmtime(now))
    if state["day"] != today or "by_source" not in state:
        state["day"], state["sent_today"], state["by_source"] = today, 0, {}
    # A sign-in is made before there is a session, so its row looks like any
    # visitor's. The sensor names the addresses its operator used, and files
    # newer than that list wait for the next one.
    operators = {str(ip) for ip in status.get("operators") or []}
    rs = rules.load()
    flt = IdentityFilter(identity(status), _env("SENSOR_ID"))
    held = state["held"]
    items, sessions = [], []
    for key in new_keys(state, min(now, float(status.get("at") or 0))):
        if time.monotonic() - t0 > RUN_LIMIT_S:
            break
        kind = restore.KEY_RE.match(key).group(4)
        for rec in read_rows(key):
            if float(rec.get("ts") or 0) < state["since"]:
                continue
            if rec.get("src_ip") in operators:
                continue
            if kind == "connections":  # accepted by the listener, so the handshake completed
                if checks.public_source(rec.get("src_ip")) and rec.get("src_port"):
                    add_rollup(state, rec, [])
                continue
            row = restore._row_from_export(rec)
            why = skip_reason(row, rs, now)
            if why:
                if why != "not_a_visitor":
                    held[why] = held.get(why, 0) + 1
                continue
            found = rs.match(row)
            mine = state["by_source"].get(row["src_ip"], 0)
            if (any(rs.rules[m["id"]]["kind"] in ("exploit", "login") for m in found)
                    and state["sent_today"] < DAILY_QUOTA and mine < SOURCE_QUOTA):
                state["sent_today"] += 1
                state["by_source"][row["src_ip"]] = mine + 1
                items.append(event(row, found, rs))
                sessions.append(row.get("session_id"))
            else:
                add_rollup(state, row, found)
        state["recent"].append(key)
    advance(state)
    rolled = closed_rollups(state, now, operators, MAX_ITEMS - len(items))
    out = finish(items + rolled, sessions + [None] * len(rolled), flt, held)
    if out:
        state["sequence"] += 1
        report = {
            "schema": SCHEMA, "dry_run": True, "sensor_id": _env("SENSOR_ID"), "country": country(_env("REGION")),
            "sequence": state["sequence"], "previous_sha256": state["previous"], "time": _iso(now),
            "release_sha256": _env("RELEASE_SHA256"), "rules_version": rs.version, "held": dict(held),
            "observations": out, "signature": None,
        }
        body = canonical(report)
        # The key depends on the sequence only: a run that fails after this
        # write is repeated under the same name, so nothing is sent twice.
        _put("%s%08d.json" % (PREVIEW_PREFIX, state["sequence"]), body)
        state["previous"] = hashlib.sha256(body).hexdigest()
        state["held"] = {}
    _put(STATE_KEY, canonical(state))
    print(json.dumps({"written": len(out), "held": held}))
    return {"written": len(out)}


def advance(state):
    """Move the cursor to the start of the day before the newest file read."""
    days = sorted({re.search(r"/(\d{4}/\d{2}/\d{2})/", k).group(1) for k in state["recent"]})
    if len(days) > 2:
        state["cursor"] = "captures/%s/%s/" % (state["instance"], days[-2])
        state["recent"] = [k for k in state["recent"] if k > state["cursor"]]
